//! 构建期 eBPF (`bpfel-freestanding`) ELF64 静态校验器：
//! 1. 校验 ELF64 头与 `EM_BPF` 机器架构；
//! 2. 扫描完整 `.symtab` 与重定位表，断言 `SHN_UNDEF` 未定义外部符号数为 0（拦截 `__multi3` / `memcpy` 等）；
//! 3. 按 Linux 内核 `kernel/bpf/verifier.c`（`check_subprogs` + `check_max_stack_depth`）规则切分全部
//!    `BPF_PSEUDO_CALL` 子程序，追踪 `r10` 直接访存（`LDX`/`ST`/`STX`）及寄存器别名偏移（`rX = r10; rX += -N`），
//!    沿完整调用图累加 8 字节对齐栈帧，断言帧层数 `<= 8`、无递归环且每个导出入口总栈深 `<= 512B`。

const std = @import("std");
const mem = std.mem;
const elf = std.elf;

pub const MAX_BPF_STACK: usize = 512;
pub const MAX_BPF_CALL_FRAMES: usize = 8;

pub const VerifyError = error{
    InvalidElfHeader,
    UnsupportedElfArch,
    TruncatedSection,
    MissingSymtab,
    UndefinedExternalSymbol,
    MissingRequiredExport,
    MisalignedBpfCode,
    TruncatedWideInsn,
    InvalidCallTarget,
    ExternalCallInstruction,
    SubprogramNotFound,
    RecursiveSubprogramCall,
    CallDepthExceeded,
    StackLimitExceeded,
    OutOfMemory,
};

pub const EntryReport = struct {
    name: []const u8,
    own_stack: usize,
    total_stack: usize,
    max_frames: usize,
};

const SubprogKey = struct {
    shndx: u16,
    offset: usize,
};

const Subprog = struct {
    key: SubprogKey,
    name: []const u8,
    end_offset: usize,
    own_stack: usize,
    callees: std.ArrayList(SubprogKey) = .empty,

    fn deinit(self: *Subprog, gpa: mem.Allocator) void {
        self.callees.deinit(gpa);
    }
};

const SecHdr = struct {
    name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_entsize: u64,
};

const SymEntry = struct {
    name_off: u32,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,

    fn symType(self: SymEntry) u4 {
        return @truncate(self.info);
    }
    fn symBind(self: SymEntry) u4 {
        return @truncate(self.info >> 4);
    }
};

fn readCString(strtab: []const u8, off: u32) VerifyError![]const u8 {
    if (off >= strtab.len) return error.TruncatedSection;
    const tail = strtab[off..];
    const end = mem.findScalar(u8, tail, 0) orelse return error.TruncatedSection;
    return tail[0..end];
}

fn sliceRange(data: []const u8, off: u64, size: u64) VerifyError![]const u8 {
    if (off > data.len or size > data.len - off) return error.TruncatedSection;
    return data[@intCast(off)..][0..@intCast(size)];
}

fn addUniqueKey(gpa: mem.Allocator, list: *std.ArrayList(SubprogKey), key: SubprogKey) !void {
    for (list.items) |existing| {
        if (existing.shndx == key.shndx and existing.offset == key.offset) return;
    }
    try list.append(gpa, key);
}

fn findSubprogIndex(subs: []const Subprog, key: SubprogKey) ?usize {
    for (subs, 0..) |sp, idx| {
        if (sp.key.shndx == key.shndx and sp.key.offset == key.offset) return idx;
    }
    return null;
}

pub fn verifyBpfElf(
    gpa: mem.Allocator,
    data: []const u8,
    required_exports: []const []const u8,
    reports_out: ?*std.ArrayList(EntryReport),
    diag_buf: ?*std.Io.Writer,
) VerifyError!void {
    if (data.len < 64 or !mem.eql(u8, data[0..4], "\x7fELF")) return error.InvalidElfHeader;
    if (data[elf.EI.CLASS] != @backingInt(elf.CLASS.@"64") or
        data[elf.EI.DATA] != @backingInt(elf.DATA.@"2LSB"))
    {
        return error.InvalidElfHeader;
    }

    const e_machine = mem.readInt(u16, data[18..20], .little);
    if (e_machine != @backingInt(elf.EM.BPF)) return error.UnsupportedElfArch;

    const e_shoff = mem.readInt(u64, data[40..48], .little);
    const e_shentsize = mem.readInt(u16, data[58..60], .little);
    const e_shnum = mem.readInt(u16, data[60..62], .little);
    if (e_shnum == 0 or e_shentsize < 64) return error.InvalidElfHeader;
    const sh_table_bytes = try sliceRange(data, e_shoff, @as(u64, e_shnum) * e_shentsize);

    var secs = try gpa.alloc(SecHdr, e_shnum);
    defer gpa.free(secs);

    var symtab_idx: ?usize = null;
    for (0..e_shnum) |i| {
        const raw = sh_table_bytes[i * e_shentsize ..][0..64];
        secs[i] = .{
            .name = mem.readInt(u32, raw[0..4], .little),
            .sh_type = mem.readInt(u32, raw[4..8], .little),
            .sh_flags = mem.readInt(u64, raw[8..16], .little),
            .sh_offset = mem.readInt(u64, raw[24..32], .little),
            .sh_size = mem.readInt(u64, raw[32..40], .little),
            .sh_link = mem.readInt(u32, raw[40..44], .little),
            .sh_info = mem.readInt(u32, raw[44..48], .little),
            .sh_entsize = mem.readInt(u64, raw[56..64], .little),
        };
        if (secs[i].sh_type != @backingInt(elf.SHT.NOBITS) and secs[i].sh_type != @backingInt(elf.SHT.NULL)) {
            _ = try sliceRange(data, secs[i].sh_offset, secs[i].sh_size);
        }
        if (secs[i].sh_type == @backingInt(elf.SHT.SYMTAB)) symtab_idx = i;
    }

    const sym_sec = secs[symtab_idx orelse return error.MissingSymtab];
    if (sym_sec.sh_entsize < 24 or sym_sec.sh_link >= e_shnum) return error.InvalidElfHeader;
    const str_sec = secs[sym_sec.sh_link];
    const strtab = try sliceRange(data, str_sec.sh_offset, str_sec.sh_size);
    const sym_bytes = try sliceRange(data, sym_sec.sh_offset, sym_sec.sh_size);
    const num_syms = sym_bytes.len / @as(usize, @intCast(sym_sec.sh_entsize));

    var syms = try gpa.alloc(SymEntry, num_syms);
    defer gpa.free(syms);

    var subprog_keys: std.ArrayList(SubprogKey) = .empty;
    defer subprog_keys.deinit(gpa);

    const SHF_EXECINSTR: u64 = 0x4;
    for (secs, 0..) |sec, idx| {
        if ((sec.sh_flags & SHF_EXECINSTR) != 0 and sec.sh_size > 0) {
            if ((sec.sh_size % 8) != 0) return error.MisalignedBpfCode;
            try addUniqueKey(gpa, &subprog_keys, .{ .shndx = @intCast(idx), .offset = 0 });
        }
    }

    const sym_step: usize = @intCast(sym_sec.sh_entsize);
    for (0..num_syms) |i| {
        const raw = sym_bytes[i * sym_step ..][0..24];
        const sym: SymEntry = .{
            .name_off = mem.readInt(u32, raw[0..4], .little),
            .info = raw[4],
            .shndx = mem.readInt(u16, raw[6..8], .little),
            .value = mem.readInt(u64, raw[8..16], .little),
            .size = mem.readInt(u64, raw[16..24], .little),
        };
        syms[i] = sym;
        if (i == 0) continue;

        const name = try readCString(strtab, sym.name_off);
        if (sym.shndx == elf.SHN_UNDEF) {
            if (diag_buf) |w| {
                w.print("bpf_verify: forbidden undefined external symbol '{s}'\n", .{name}) catch {};
            }
            return error.UndefinedExternalSymbol;
        }
        if (sym.symType() == @backingInt(elf.STT.FUNC)) {
            if (sym.shndx >= e_shnum or (secs[sym.shndx].sh_flags & SHF_EXECINSTR) == 0) {
                return error.InvalidCallTarget;
            }
            if ((sym.value % 8) != 0 or sym.value >= secs[sym.shndx].sh_size) {
                return error.InvalidCallTarget;
            }
            try addUniqueKey(gpa, &subprog_keys, .{
                .shndx = sym.shndx,
                .offset = @intCast(sym.value),
            });
        }
    }

    for (required_exports) |req| {
        var found = false;
        for (syms[1..]) |sym| {
            if (sym.symType() == @backingInt(elf.STT.FUNC) and
                sym.symBind() == @backingInt(elf.STB.GLOBAL) and
                sym.size > 0)
            {
                const name = try readCString(strtab, sym.name_off);
                if (mem.eql(u8, name, req)) {
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            if (diag_buf) |w| {
                w.print("bpf_verify: missing required global export '{s}'\n", .{req}) catch {};
            }
            return error.MissingRequiredExport;
        }
    }

    const RelocCall = struct {
        src_shndx: u16,
        insn_off: usize,
        dst: SubprogKey,
    };
    var reloc_calls: std.ArrayList(RelocCall) = .empty;
    defer reloc_calls.deinit(gpa);

    for (secs) |sec| {
        const is_rel = sec.sh_type == @backingInt(elf.SHT.REL);
        const is_rela = sec.sh_type == @backingInt(elf.SHT.RELA);
        if (!is_rel and !is_rela) continue;
        if (sec.sh_info >= e_shnum) return error.InvalidElfHeader;
        const target_sec = secs[sec.sh_info];
        if ((target_sec.sh_flags & SHF_EXECINSTR) == 0) continue;

        const min_ent: usize = if (is_rela) 24 else 16;
        const ent_size: usize = @intCast(@max(sec.sh_entsize, min_ent));
        const rel_bytes = try sliceRange(data, sec.sh_offset, sec.sh_size);
        const target_code = try sliceRange(data, target_sec.sh_offset, target_sec.sh_size);

        var roff: usize = 0;
        while (roff + ent_size <= rel_bytes.len) : (roff += ent_size) {
            const r_offset = mem.readInt(u64, rel_bytes[roff..][0..8], .little);
            const r_info = mem.readInt(u64, rel_bytes[roff + 8 ..][0..8], .little);
            const r_addend: i64 = if (is_rela) mem.readInt(i64, rel_bytes[roff + 16 ..][0..8], .little) else 0;
            const sym_idx: usize = @intCast(r_info >> 32);
            if (sym_idx >= syms.len) return error.InvalidElfHeader;
            const sym = syms[sym_idx];
            if (sym.shndx == elf.SHN_UNDEF) return error.UndefinedExternalSymbol;

            if (r_offset + 8 <= target_code.len and target_code[@intCast(r_offset)] == 0x85) {
                if (sym.shndx >= e_shnum or (secs[sym.shndx].sh_flags & SHF_EXECINSTR) == 0) {
                    return error.InvalidCallTarget;
                }
                const base_val: i64 = @intCast(sym.value);
                const dst_off_signed = base_val + r_addend;
                if (dst_off_signed < 0 or @rem(dst_off_signed, 8) != 0) return error.InvalidCallTarget;
                const dst_off: usize = @intCast(dst_off_signed);
                if (dst_off >= secs[sym.shndx].sh_size) return error.InvalidCallTarget;
                const dst_key: SubprogKey = .{ .shndx = sym.shndx, .offset = dst_off };
                try addUniqueKey(gpa, &subprog_keys, dst_key);
                try reloc_calls.append(gpa, .{
                    .src_shndx = @intCast(sec.sh_info),
                    .insn_off = @intCast(r_offset),
                    .dst = dst_key,
                });
            }
        }
    }

    for (secs, 0..) |sec, shndx| {
        if ((sec.sh_flags & SHF_EXECINSTR) == 0 or sec.sh_size == 0) continue;
        const code = try sliceRange(data, sec.sh_offset, sec.sh_size);
        var pc: usize = 0;
        while (pc < code.len) {
            const op = code[pc];
            const regs = code[pc + 1];
            const imm32 = mem.readInt(i32, code[pc + 4 ..][0..4], .little);
            if (op == 0x18) {
                if (pc + 16 > code.len or code[pc + 8] != 0) return error.TruncatedWideInsn;
                pc += 16;
                continue;
            }
            if (op == 0x85 and (regs >> 4) == 1) {
                var is_relocated = false;
                for (reloc_calls.items) |rc| {
                    if (rc.src_shndx == shndx and rc.insn_off == pc) {
                        is_relocated = true;
                        break;
                    }
                }
                if (!is_relocated) {
                    const target_signed = @as(i64, @intCast(pc)) + (@as(i64, imm32) + 1) * 8;
                    if (target_signed < 0 or @rem(target_signed, 8) != 0) return error.InvalidCallTarget;
                    const target: usize = @intCast(target_signed);
                    if (target >= code.len) return error.InvalidCallTarget;
                    try addUniqueKey(gpa, &subprog_keys, .{ .shndx = @intCast(shndx), .offset = target });
                }
            }
            pc += 8;
        }
    }

    mem.sort(SubprogKey, subprog_keys.items, {}, struct {
        fn lessThan(_: void, a: SubprogKey, b: SubprogKey) bool {
            if (a.shndx != b.shndx) return a.shndx < b.shndx;
            return a.offset < b.offset;
        }
    }.lessThan);

    var subprogs = try gpa.alloc(Subprog, subprog_keys.items.len);
    for (subprog_keys.items, 0..) |key, idx| {
        const next_off: usize = if (idx + 1 < subprog_keys.items.len and subprog_keys.items[idx + 1].shndx == key.shndx)
            subprog_keys.items[idx + 1].offset
        else
            @intCast(secs[key.shndx].sh_size);

        var sp_name: []const u8 = "<local_subprog>";
        for (syms[1..]) |sym| {
            if (sym.symType() == @backingInt(elf.STT.FUNC) and sym.shndx == key.shndx and sym.value == key.offset) {
                const candidate = try readCString(strtab, sym.name_off);
                if (candidate.len > 0) {
                    sp_name = candidate;
                    break;
                }
            }
        }
        subprogs[idx] = .{
            .key = key,
            .name = sp_name,
            .end_offset = next_off,
            .own_stack = 0,
        };
    }
    defer {
        for (subprogs) |*sp| sp.deinit(gpa);
        gpa.free(subprogs);
    }

    for (subprogs) |*sp| {
        const sec = secs[sp.key.shndx];
        const code = try sliceRange(data, sec.sh_offset, sec.sh_size);
        var min_fp_off: i64 = 0;
        var fp_delta: [11]?i64 = @splat(null);
        fp_delta[10] = 0;

        var pc = sp.key.offset;
        while (pc < sp.end_offset) {
            const op = code[pc];
            const regs = code[pc + 1];
            const dst: u4 = @truncate(regs);
            const src: u4 = @truncate(regs >> 4);
            const off16 = mem.readInt(i16, code[pc + 2 ..][0..2], .little);
            const imm32 = mem.readInt(i32, code[pc + 4 ..][0..4], .little);
            const cls: u3 = @truncate(op);

            if (op == 0x18) {
                if (pc + 16 > sp.end_offset) return error.TruncatedWideInsn;
                if (dst < 10) fp_delta[dst] = null;
                pc += 16;
                continue;
            }

            switch (cls) {
                0x01 => { // BPF_LDX: dst = *(src + off16)
                    if (src <= 10) {
                        if (fp_delta[src]) |d| min_fp_off = @min(min_fp_off, d + off16);
                    }
                    if (dst < 10) fp_delta[dst] = null;
                },
                0x02, 0x03 => { // BPF_ST / BPF_STX: *(dst + off16) = ...
                    if (dst <= 10) {
                        if (fp_delta[dst]) |d| min_fp_off = @min(min_fp_off, d + off16);
                    }
                    if (cls == 0x03 and (op & 0xe0) == 0xc0 and src < 10) {
                        fp_delta[src] = null;
                    }
                },
                0x05, 0x06 => { // BPF_JMP / BPF_JMP32
                    if (op == 0x85) {
                        var relocated_dst: ?SubprogKey = null;
                        for (reloc_calls.items) |rc| {
                            if (rc.src_shndx == sp.key.shndx and rc.insn_off == pc) {
                                relocated_dst = rc.dst;
                                break;
                            }
                        }
                        if (relocated_dst) |dst_key| {
                            try addUniqueKey(gpa, &sp.callees, dst_key);
                        } else if (src == 1) {
                            const target: usize = @intCast(@as(i64, @intCast(pc)) + (@as(i64, imm32) + 1) * 8);
                            try addUniqueKey(gpa, &sp.callees, .{ .shndx = sp.key.shndx, .offset = target });
                        } else if (src == 0) {
                            if (imm32 <= 0) return error.ExternalCallInstruction;
                        } else {
                            return error.ExternalCallInstruction;
                        }
                        for (0..6) |r| fp_delta[r] = null;
                    }
                },
                0x07 => { // BPF_ALU64
                    if (op == 0xbf) {
                        if (dst < 10) fp_delta[dst] = if (src <= 10) fp_delta[src] else null;
                    } else if (op == 0x07) {
                        if (dst < 10) {
                            if (fp_delta[dst]) |*d| {
                                d.* += imm32;
                                min_fp_off = @min(min_fp_off, d.*);
                            }
                        }
                    } else if (op == 0x17) {
                        if (dst < 10) {
                            if (fp_delta[dst]) |*d| {
                                d.* -= imm32;
                                min_fp_off = @min(min_fp_off, d.*);
                            }
                        }
                    } else if (dst < 10) {
                        fp_delta[dst] = null;
                    }
                },
                else => { // BPF_LD / BPF_ALU32
                    if (dst < 10) fp_delta[dst] = null;
                },
            }
            pc += 8;
        }
        sp.own_stack = mem.alignForward(usize, @intCast(-min_fp_off), 8);
    }

    const WalkResult = struct {
        total_stack: usize,
        max_frames: usize,
    };
    const Walker = struct {
        subs: []const Subprog,
        diag: ?*std.Io.Writer,

        fn dfs(self: @This(), idx: usize, depth: usize, visited: *[MAX_BPF_CALL_FRAMES]usize) VerifyError!WalkResult {
            for (visited[0..depth]) |prev| {
                if (prev == idx) return error.RecursiveSubprogramCall;
            }
            if (depth >= MAX_BPF_CALL_FRAMES) return error.CallDepthExceeded;
            visited[depth] = idx;

            const sp = self.subs[idx];
            var best: WalkResult = .{ .total_stack = sp.own_stack, .max_frames = 1 };
            for (sp.callees.items) |callee_key| {
                const callee_idx = findSubprogIndex(self.subs, callee_key) orelse return error.SubprogramNotFound;
                const child = try self.dfs(callee_idx, depth + 1, visited);
                const candidate_stack = sp.own_stack + child.total_stack;
                if (candidate_stack > best.total_stack or
                    (candidate_stack == best.total_stack and 1 + child.max_frames > best.max_frames))
                {
                    best = .{
                        .total_stack = candidate_stack,
                        .max_frames = 1 + child.max_frames,
                    };
                }
            }
            if (best.total_stack > MAX_BPF_STACK) {
                if (self.diag) |w| {
                    w.print(
                        "bpf_verify: '{s}' (shndx={d}+0x{x}) cumulative stack {d}B exceeds {d}B limit (own={d}B, frames={d})\n",
                        .{ sp.name, sp.key.shndx, sp.key.offset, best.total_stack, MAX_BPF_STACK, sp.own_stack, best.max_frames },
                    ) catch {};
                }
                return error.StackLimitExceeded;
            }
            return best;
        }
    };

    const walker: Walker = .{ .subs = subprogs, .diag = diag_buf };
    var visited: [MAX_BPF_CALL_FRAMES]usize = undefined;

    for (0..subprogs.len) |idx| {
        const res = try walker.dfs(idx, 0, &visited);
        if (reports_out) |out| {
            if (!mem.eql(u8, subprogs[idx].name, "<local_subprog>")) {
                try out.append(gpa, .{
                    .name = subprogs[idx].name,
                    .own_stack = subprogs[idx].own_stack,
                    .total_stack = res.total_stack,
                    .max_frames = res.max_frames,
                });
            }
        }
    }
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var err_buf: [1024]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writerStreaming(io, &err_buf);
    const err_out = &stderr_writer.interface;

    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, gpa);
    defer args_it.deinit();
    _ = args_it.next();
    const obj_path = args_it.next() orelse {
        try err_out.writeAll("usage: bpf_verify <bpf-elf-obj>\n");
        try err_out.flush();
        std.process.exit(2);
    };

    const data = try std.Io.Dir.cwd().readFileAlloc(io, obj_path, gpa, .limited(32 * 1024 * 1024));
    defer gpa.free(data);

    const required = [_][]const u8{
        "xdp_compact_reply",
        "xdp_map_builder_reply",
        "xdp_wire_compare",
    };
    verifyBpfElf(gpa, data, &required, null, err_out) catch |err| {
        try err_out.print("bpf_verify failed on '{s}': {t}\n", .{ obj_path, err });
        try err_out.flush();
        std.process.exit(1);
    };
}

fn bpfInsn(op: u8, dst: u4, src: u4, off16: i16, imm32: i32) [8]u8 {
    var out: [8]u8 = undefined;
    out[0] = op;
    out[1] = (@as(u8, src) << 4) | @as(u8, dst);
    mem.writeInt(i16, out[2..4], off16, .little);
    mem.writeInt(i32, out[4..8], imm32, .little);
    return out;
}

fn buildTestBpfElf(
    gpa: mem.Allocator,
    code: []const u8,
    func_name: []const u8,
    undef_name: ?[]const u8,
) ![]u8 {
    var strtab: std.ArrayList(u8) = .empty;
    defer strtab.deinit(gpa);
    try strtab.append(gpa, 0);
    const func_name_off: u32 = @intCast(strtab.items.len);
    try strtab.appendSlice(gpa, func_name);
    try strtab.append(gpa, 0);
    var undef_name_off: u32 = 0;
    if (undef_name) |un| {
        undef_name_off = @intCast(strtab.items.len);
        try strtab.appendSlice(gpa, un);
        try strtab.append(gpa, 0);
    }

    const num_syms: usize = if (undef_name != null) 3 else 2;
    const symtab_size = num_syms * 24;
    const ehdr_size: usize = 64;
    const text_off = ehdr_size;
    const str_off = mem.alignForward(usize, text_off + code.len, 8);
    const sym_off = mem.alignForward(usize, str_off + strtab.items.len, 8);
    const sh_off = mem.alignForward(usize, sym_off + symtab_size, 8);
    const sh_num: usize = 4; // NULL, .text, .strtab, .symtab
    const total_len = sh_off + sh_num * 64;

    var out = try gpa.alloc(u8, total_len);
    @memset(out, 0);

    @memcpy(out[0..4], "\x7fELF");
    out[elf.EI.CLASS] = @backingInt(elf.CLASS.@"64");
    out[elf.EI.DATA] = @backingInt(elf.DATA.@"2LSB");
    out[elf.EI.VERSION] = 1;
    mem.writeInt(u16, out[16..18], @backingInt(elf.ET.REL), .little);
    mem.writeInt(u16, out[18..20], @backingInt(elf.EM.BPF), .little);
    mem.writeInt(u32, out[20..24], 1, .little);
    mem.writeInt(u64, out[40..48], sh_off, .little);
    mem.writeInt(u16, out[52..54], 64, .little);
    mem.writeInt(u16, out[58..60], 64, .little);
    mem.writeInt(u16, out[60..62], @intCast(sh_num), .little);
    mem.writeInt(u16, out[62..64], 2, .little);

    @memcpy(out[text_off..][0..code.len], code);
    @memcpy(out[str_off..][0..strtab.items.len], strtab.items);

    // Sym 1: global func at .text (shndx = 1)
    const sym1 = out[sym_off + 24 ..][0..24];
    mem.writeInt(u32, sym1[0..4], func_name_off, .little);
    sym1[4] = (@as(u8, @backingInt(elf.STB.GLOBAL)) << 4) | @backingInt(elf.STT.FUNC);
    mem.writeInt(u16, sym1[6..8], 1, .little);
    mem.writeInt(u64, sym1[8..16], 0, .little);
    mem.writeInt(u64, sym1[16..24], code.len, .little);

    if (undef_name != null) {
        const sym2 = out[sym_off + 48 ..][0..24];
        mem.writeInt(u32, sym2[0..4], undef_name_off, .little);
        sym2[4] = (@as(u8, @backingInt(elf.STB.GLOBAL)) << 4) | @backingInt(elf.STT.NOTYPE);
        mem.writeInt(u16, sym2[6..8], elf.SHN_UNDEF, .little);
    }

    // Section 1: .text
    const sh1 = out[sh_off + 64 ..][0..64];
    mem.writeInt(u32, sh1[4..8], @backingInt(elf.SHT.PROGBITS), .little);
    mem.writeInt(u64, sh1[8..16], 0x6, .little); // SHF_ALLOC | SHF_EXECINSTR
    mem.writeInt(u64, sh1[24..32], text_off, .little);
    mem.writeInt(u64, sh1[32..40], code.len, .little);

    // Section 2: .strtab
    const sh2 = out[sh_off + 128 ..][0..64];
    mem.writeInt(u32, sh2[4..8], @backingInt(elf.SHT.STRTAB), .little);
    mem.writeInt(u64, sh2[24..32], str_off, .little);
    mem.writeInt(u64, sh2[32..40], strtab.items.len, .little);

    // Section 3: .symtab
    const sh3 = out[sh_off + 192 ..][0..64];
    mem.writeInt(u32, sh3[4..8], @backingInt(elf.SHT.SYMTAB), .little);
    mem.writeInt(u64, sh3[24..32], sym_off, .little);
    mem.writeInt(u64, sh3[32..40], symtab_size, .little);
    mem.writeInt(u32, sh3[40..44], 2, .little); // sh_link -> .strtab
    mem.writeInt(u64, sh3[56..64], 24, .little);

    return out;
}

test "bpf_verify enforces undefined symbols, r10 alias stack sum, and recursion" {
    const gpa = std.testing.allocator;

    // 1. 合法 2 层调用：caller (r1 = r10; r1 += -256; call +1; exit) + callee ([r10 - 256] = 0; exit) => 512B 恰好通过
    {
        const code = bpfInsn(0xbf, 1, 10, 0, 0) ++
            bpfInsn(0x07, 1, 0, 0, -256) ++
            bpfInsn(0x85, 0, 1, 0, 1) ++
            bpfInsn(0x95, 0, 0, 0, 0) ++
            bpfInsn(0x7a, 10, 0, -256, 0) ++
            bpfInsn(0x95, 0, 0, 0, 0);
        const elf_bytes = try buildTestBpfElf(gpa, &code, "xdp_prog", null);
        defer gpa.free(elf_bytes);
        var reports: std.ArrayList(EntryReport) = .empty;
        defer reports.deinit(gpa);
        try verifyBpfElf(gpa, elf_bytes, &.{"xdp_prog"}, &reports, null);
        try std.testing.expectEqual(@as(usize, 1), reports.items.len);
        try std.testing.expectEqual(@as(usize, 512), reports.items[0].total_stack);
        try std.testing.expectEqual(@as(usize, 2), reports.items[0].max_frames);
    }

    // 2. 跨子程序栈累加超限：caller (320B via r10 alias) + callee (200B via ST) = 520B > 512B -> StackLimitExceeded
    {
        const code = bpfInsn(0xbf, 1, 10, 0, 0) ++
            bpfInsn(0x07, 1, 0, 0, -320) ++
            bpfInsn(0x85, 0, 1, 0, 1) ++
            bpfInsn(0x95, 0, 0, 0, 0) ++
            bpfInsn(0x7a, 10, 0, -200, 0) ++
            bpfInsn(0x95, 0, 0, 0, 0);
        const elf_bytes = try buildTestBpfElf(gpa, &code, "xdp_prog", null);
        defer gpa.free(elf_bytes);
        try std.testing.expectError(
            error.StackLimitExceeded,
            verifyBpfElf(gpa, elf_bytes, &.{"xdp_prog"}, null, null),
        );
    }

    // 3. 含未定义外部符号（如 __multi3） -> UndefinedExternalSymbol
    {
        const code = bpfInsn(0xb7, 0, 0, 0, 0) ++ bpfInsn(0x95, 0, 0, 0, 0);
        const elf_bytes = try buildTestBpfElf(gpa, &code, "xdp_prog", "__multi3");
        defer gpa.free(elf_bytes);
        try std.testing.expectError(
            error.UndefinedExternalSymbol,
            verifyBpfElf(gpa, elf_bytes, &.{"xdp_prog"}, null, null),
        );
    }

    // 4. 子程序自递归环 -> RecursiveSubprogramCall
    {
        const code = bpfInsn(0x85, 0, 1, 0, -1) ++ bpfInsn(0x95, 0, 0, 0, 0);
        const elf_bytes = try buildTestBpfElf(gpa, &code, "xdp_prog", null);
        defer gpa.free(elf_bytes);
        try std.testing.expectError(
            error.RecursiveSubprogramCall,
            verifyBpfElf(gpa, elf_bytes, &.{"xdp_prog"}, null, null),
        );
    }
}
