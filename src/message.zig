const std = @import("std");
const mem = std.mem;
const Header = @import("header.zig").Header;
const Type = @import("types.zig").Type;
const OptionCode = @import("types.zig").OptionCode;
const ExtendedRcode = @import("types.zig").ExtendedRcode;
const Error = @import("errors.zig").Error;
const Question = @import("parser.zig").Question;
const ResourceRecord = @import("parser.zig").ResourceRecord;
const Parser = @import("parser.zig").MessageParser;
pub const Edns = @import("parser.zig").EdnsParams;
const RData = @import("rdata.zig").RData;
const validateSvcParams = @import("rdata.zig").validateSvcParams;
const validateOptOptionsForEncode = @import("rdata.zig").validateOptOptionsForEncode;
const NameCursor = @import("name.zig").NameCursor;
const CompactDecodedName = @import("name.zig").CompactDecodedName;
const decodePresentationCompact = @import("name.zig").decodePresentationCompact;
const decodePresentationSlice = @import("name.zig").decodePresentationSlice;
const MESSAGE_POINTER_FLOOR = @import("name.zig").MESSAGE_POINTER_FLOOR;

/// 压缩表槽位数。NSEC 链、大量胶水记录、ANY 应答很容易写出几十个不同后缀；
/// 表一满后续名字只能整名展开，报文变大 -> TC -> 退回 TCP。
const MAX_COMPRESSION = 128;
/// 14 位压缩指针可寻址的最大偏移。超过此偏移的名字永远不能作为指针目标，
/// 不占用压缩表槽位。
const MAX_POINTER_OFFSET = 0x3FFF;
const MAX_NAME_LENGTH = 255;

/// DNS 报文分区（RFC 1035 4.1）。构造时记录必须按此顺序添加。
pub const Section = enum { question, answer, authority, additional };

/// 绑定 Header 四分区计数的严格顺序报文解析器（RFC 1035 §4.1 / RFC 6891 §6.1.1）：
/// - 按 QDCOUNT/ANCOUNT/NSCOUNT/ARCOUNT 精确控制边界（QDCOUNT=0 时 nextQuestion 直接返回 null，防误把 OPT 当 Question）；
/// - 拒绝混入 Answer / Authority 区的 OPT 记录（error.MisplacedOptRecord）；
/// - 校验附加区至多一条单字节根 OPT 记录，并在首次消费 OPT 时直接缓存完整 `Edns`（通过 `edns()` 零重复获取）；
/// - 提供 `skipQuestions` / `skipAnswers` / `skipAuthorities` / `skipAdditionals` 快速跳过无需逐条消费的分区；
/// - `expectEnd()` 校验四分区全部消费完毕且报文末尾无残留字节（error.TrailingBytes）。
pub const SectionParser = struct {
    parser: Parser,
    qd_rem: u16,
    an_rem: u16,
    ns_rem: u16,
    ar_rem: u16,
    opt_edns: ?Edns = null,

    pub inline fn nextQuestion(self: *SectionParser) Error!?Question {
        if (self.qd_rem == 0) return null;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        const q = (try self.parser.nextQuestion()) orelse return error.PacketTooShort;
        self.qd_rem -= 1;
        return q;
    }

    pub fn skipQuestions(self: *SectionParser) Error!void {
        if (self.qd_rem == 0) return;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        try self.parser.skipQuestions(self.qd_rem);
        self.qd_rem = 0;
    }

    pub fn nextAnswer(self: *SectionParser) Error!?ResourceRecord {
        if (self.qd_rem != 0) return error.InvalidRecordOrder;
        if (self.an_rem == 0) return null;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        const rr = (try self.parser.nextRR()) orelse return error.PacketTooShort;
        if (rr.rtype == .OPT) return error.MisplacedOptRecord;
        self.an_rem -= 1;
        return rr;
    }

    pub fn skipAnswers(self: *SectionParser) Error!void {
        if (self.qd_rem != 0) return error.InvalidRecordOrder;
        if (self.an_rem == 0) return;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        try self.parser.skipNonAdditionalRecords(self.an_rem);
        self.an_rem = 0;
    }

    pub fn nextAuthority(self: *SectionParser) Error!?ResourceRecord {
        if (self.qd_rem != 0 or self.an_rem != 0) return error.InvalidRecordOrder;
        if (self.ns_rem == 0) return null;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        const rr = (try self.parser.nextRR()) orelse return error.PacketTooShort;
        if (rr.rtype == .OPT) return error.MisplacedOptRecord;
        self.ns_rem -= 1;
        return rr;
    }

    pub fn skipAuthorities(self: *SectionParser) Error!void {
        if (self.qd_rem != 0 or self.an_rem != 0) return error.InvalidRecordOrder;
        if (self.ns_rem == 0) return;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        try self.parser.skipNonAdditionalRecords(self.ns_rem);
        self.ns_rem = 0;
    }

    pub fn nextAdditional(self: *SectionParser) Error!?ResourceRecord {
        if (self.qd_rem != 0 or self.an_rem != 0 or self.ns_rem != 0) return error.InvalidRecordOrder;
        if (self.ar_rem == 0) return null;
        const saved_pos = self.parser.pos;
        errdefer self.parser.pos = saved_pos;
        const rr = (try self.parser.nextRR()) orelse return error.PacketTooShort;
        if (rr.rtype == .OPT) {
            if (self.opt_edns != null) return error.MultipleOptRecords;
            if (rr.name_pos >= self.parser.buffer.len or self.parser.buffer[rr.name_pos] != 0) {
                return error.MalformedName;
            }
            try Edns.parseOptInto(rr, &self.opt_edns);
        }
        self.ar_rem -= 1;
        return rr;
    }

    pub fn skipAdditionals(self: *SectionParser) Error!void {
        if (self.qd_rem != 0 or self.an_rem != 0 or self.ns_rem != 0) return error.InvalidRecordOrder;
        if (self.ar_rem == 0) return;
        const saved_pos = self.parser.pos;
        const saved_ar = self.ar_rem;
        const had_opt = self.opt_edns != null;
        errdefer {
            self.parser.pos = saved_pos;
            self.ar_rem = saved_ar;
            if (!had_opt) self.opt_edns = null;
        }
        while (try self.nextAdditional()) |_| {}
    }

    /// 返回附加区消费过程中已解析缓存的 EDNS(0) 参数（单趟零重复解码；未出现 OPT 或尚未读附加区时为 null）。
    pub inline fn edns(self: *const SectionParser) ?Edns {
        return self.opt_edns;
    }

    /// 返回附加区已缓存 EDNS(0) 参数的只读指针（供栈敏感场景零拷贝传递，避免 112B `?Edns` 按值拷出）。
    pub inline fn ednsPtr(self: *const SectionParser) ?*const Edns {
        return if (self.opt_edns) |*e| e else null;
    }

    pub inline fn parseRData(self: *const SectionParser, rr: ResourceRecord) Error!RData {
        return self.parser.parseRData(rr);
    }

    /// 解析 RFC 2136 UPDATE 报文中 PREREQUISITE（`nextAnswer`）与 UPDATE（`nextAuthority`）分区的 RDATA；
    /// ADDITIONAL 分区（`nextAdditional`）仍请使用 `parseRData`（OPT 走 `edns()`）。
    pub inline fn parseUpdateRData(self: *const SectionParser, rr: ResourceRecord) Error!?RData {
        return self.parser.parseUpdateRData(rr);
    }

    pub inline fn formatNameAt(self: *const SectionParser, offset: usize, out_buf: []u8) Error![]const u8 {
        return self.parser.formatNameAt(offset, out_buf);
    }

    pub inline fn nameEqualsAt(self: *const SectionParser, offset: usize, expected: []const u8) Error!bool {
        return self.parser.nameEqualsAt(offset, expected);
    }

    /// 校验四个分区声明的记录均已按序消费完毕（未读完前置记录时返回 `error.InvalidRecordOrder`），
    /// 且报文末尾不存在未声明的残留字节（若有则返回 `error.TrailingBytes`）。
    pub inline fn expectEnd(self: *const SectionParser) Error!void {
        if (self.qd_rem != 0 or self.an_rem != 0 or self.ns_rem != 0 or self.ar_rem != 0) {
            return error.InvalidRecordOrder;
        }
        return self.parser.expectEnd();
    }
};

/// 核心解析/构造器
pub const Message = struct {
    header: Header,
    buffer: []const u8, // 原始数据引用

    /// 初始化解析 (零分配)
    pub inline fn parse(raw: []const u8) !Message {
        if (raw.len < 12) return error.PacketTooShort;
        // DNS 报文上限 65535（TCP 长度前缀为 u16；偏移/指针亦以 u16 计）。
        if (raw.len > 0xFFFF) return error.MessageTooLong;
        const header = Header.decode(raw[0..12]);
        return Message{ .header = header, .buffer = raw };
    }

    /// 解析 TCP 组帧报文：2 字节大端长度前缀 + DNS 报文（RFC 1035 4.2.2）。
    /// buffer 引用去除前缀后的 DNS 报文切片（零拷贝）。
    pub fn parseTcp(raw: []const u8) !Message {
        return (try parseTcpFrame(raw)).message;
    }

    pub const TcpFrame = struct { message: Message, frame_len: usize };

    /// 同 parseTcp，但额外返回本帧消耗的总字节数（含 2 字节前缀）。
    /// 供 RFC 7766 单连接多查询（TCP 流水线）时定位下一帧：next = buf[frame_len..]。
    pub fn parseTcpFrame(raw: []const u8) !TcpFrame {
        if (raw.len < 2) return error.PacketTooShort;
        const msg_len = mem.readInt(u16, raw[0..2], .big);
        // DNS 报文头固定 12 字节；声明长度 <12 的 TCP 帧永远不可能合法，
        // 返回专用 MalformedHeader 以便与「半包未收齐」(PacketTooShort) 区分，防止流水线死等。
        if (msg_len < 12) return error.MalformedHeader;
        const frame_len = 2 + @as(usize, msg_len);
        if (raw.len < frame_len) return error.PacketTooShort;
        return .{ .message = try Message.parse(raw[2..frame_len]), .frame_len = frame_len };
    }

    /// 返回绑定本报文 Header 计数的严格四分区解析器。
    pub inline fn sections(self: Message) SectionParser {
        return .{
            .parser = Parser.init(self.buffer),
            .qd_rem = self.header.qdcount,
            .an_rem = self.header.ancount,
            .ns_rem = self.header.nscount,
            .ar_rem = self.header.arcount,
        };
    }

    /// 整包严格 EDNS(0) 解析与结构校验（RFC 1035 §4.1 / RFC 6891 §6.1.1）：
    /// 直接复用 `SectionParser` 单趟校验四分区边界、拒绝非附加区 OPT 与包尾残余字节。
    pub fn findEdns(self: Message) Error!?Edns {
        var secs = self.sections();
        try secs.skipQuestions();
        try secs.skipAnswers();
        try secs.skipAuthorities();
        try secs.skipAdditionals();
        try secs.expectEnd();
        return secs.edns();
    }

    pub const RrsigSpec = struct {
        type_covered: u16,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        expiration: u32,
        inception: u32,
        key_tag: u16,
        signer: []const u8,
        signature: []const u8,
    };

    pub const Nsec3Spec = struct {
        hash_algorithm: u8,
        flags: u8,
        iterations: u16,
        salt: []const u8,
        next_hashed_owner: []const u8,
        types: []const u16, // 升序去重
    };

    /// 默认高性能响应构造器（128 槽位后缀压缩表）。
    pub const Builder = CustomBuilder(MAX_COMPRESSION);

    /// 紧凑零表响应构造器（结构体仅 64B，可直接放上 eBPF/XDP 512B 栈；仍支持首名与最近名 `0xC0XX` 指针压缩）。
    pub const CompactBuilder = CustomBuilder(0);

    /// 参数化压缩表容量的报文构造器（`0 <= max_compression <= 128`）。
    pub fn CustomBuilder(comptime max_compression: usize) type {
        comptime std.debug.assert(max_compression <= MAX_COMPRESSION);
        return struct {
            const Self = @This();
            const BUCKET_COUNT = if (max_compression > 16) 64 else 0;
            const BUCKET_MASK: u8 = if (BUCKET_COUNT > 0) BUCKET_COUNT - 1 else 0;
            pub const BUCKET_THRESHOLD: u8 = 16;
            const EMPTY_BUCKET: u8 = 0xFF;

            pub const Rrsig = RrsigSpec;
            pub const Nsec3 = Nsec3Spec;

            buf: []u8, // DNS 报文区域（TCP 时为 dest[2..]）
            dest: []u8, // 完整目标缓冲区（含可能的 2 字节 TCP 长度前缀）
            pos: usize,
            prefix_len: u8, // DNS 报文前保留字节数：0=UDP, 2=TCP
            compression_count: u8,
            section: Section, // 当前分区，用于自动计数
            opt_added: bool, // RFC 6891 §6.1.1: 一个报文至多一个 OPT 记录
            implicit_opt_section: bool, // addOptRecord 隐式跳到 .additional 后的保护锁，防后续误写回答变 NODATA
            tsig_added: bool, // RFC 8945 §5.1: TSIG 必须是附加区最后一条记录，其后禁止再追加任何记录
            first_wire_clean: bool, // first_unindexed_pos 名字标签内是否不含 '.' / '\\'
            last_wire_clean: bool, // last_wire_pos 名字标签内是否不含 '.' / '\\'
            // 首个非根名字仅记录偏移（0 表示无），延迟到第 2 个不同名字查表时再建后缀哈希
            first_unindexed_pos: u16,
            // 最近写出的可复用域名偏移（0 表示无），覆盖同名 RRset 与 QNAME 回显直出 0xC0XX
            last_wire_pos: u16,
            // setEdns 预留字节数（0 表示无预留；>0 时完整 OPT 记录已冻结编码于 buf[buf.len - reserved_bytes .. buf.len]）
            reserved_bytes: u16,
            qd: u16,
            an: u16,
            ns: u16,
            ar: u16,
            compression_hash: [max_compression]u16,
            compression_pos: [max_compression]u16,
            compression_prev: [max_compression]u8,
            compression_buckets: [BUCKET_COUNT]u8,
            // 随 Builder 实例持有的解码与哈希暂存区（eBPF 下随 per-CPU map 驻留，不在 512B 栈上分配；CompactBuilder 下为 void 零字节）
            wire_scratch: if (max_compression > 0) [MAX_NAME_LENGTH + 1]u8 else void,
            hash_scratch: if (max_compression > 0) [16]u16 else void,

            pub inline fn init(dest: []u8) Error!Self {
                return initFramed(dest, 0);
            }

            /// 构造 TCP 报文：预留 2 字节长度前缀，DNS 报文写入 dest[2..]，用 finishTcp 收尾。
            pub inline fn initTcp(dest: []u8) Error!Self {
                return initFramed(dest, 2);
            }

            inline fn initFramed(dest: []u8, prefix_len: u8) Error!Self {
                if (dest.len < @as(usize, prefix_len) + 12) return Error.BufferTooSmall;
                const avail = @min(dest.len - prefix_len, 0xFFFF);
                return .{
                    .buf = dest[prefix_len .. prefix_len + avail],
                    .dest = dest,
                    .pos = 12,
                    .prefix_len = prefix_len,
                    .compression_count = 0,
                    .section = .question,
                    .opt_added = false,
                    .implicit_opt_section = false,
                    .tsig_added = false,
                    .first_wire_clean = false,
                    .last_wire_clean = false,
                    .first_unindexed_pos = 0,
                    .last_wire_pos = 0,
                    .reserved_bytes = 0,
                    .qd = 0,
                    .an = 0,
                    .ns = 0,
                    .ar = 0,
                    .compression_hash = undefined,
                    .compression_pos = undefined,
                    .compression_prev = undefined,
                    .compression_buckets = undefined,
                    .wire_scratch = if (max_compression > 0) undefined else {},
                    .hash_scratch = if (max_compression > 0) undefined else {},
                };
            }

            /// 就地重置为 UDP 报文构造器，供高频请求循环或 eBPF per-CPU map 指针直接初始化复用。
            pub fn reset(self: *Self, dest: []u8) Error!void {
                return self.resetFramed(dest, 0);
            }

            /// 就地重置为 TCP 组帧报文构造器（预留 2 字节长度前缀）。
            pub fn resetTcp(self: *Self, dest: []u8) Error!void {
                return self.resetFramed(dest, 2);
            }

            fn resetFramed(self: *Self, dest: []u8, prefix_len: u8) Error!void {
                if (dest.len < @as(usize, prefix_len) + 12) return Error.BufferTooSmall;
                const avail = @min(dest.len - prefix_len, 0xFFFF);
                self.buf = dest[prefix_len .. prefix_len + avail];
                self.dest = dest;
                self.pos = 12;
                self.prefix_len = prefix_len;
                self.compression_count = 0;
                self.section = .question;
                self.opt_added = false;
                self.implicit_opt_section = false;
                self.tsig_added = false;
                self.first_wire_clean = false;
                self.last_wire_clean = false;
                self.first_unindexed_pos = 0;
                self.last_wire_pos = 0;
                self.reserved_bytes = 0;
                self.qd = 0;
                self.an = 0;
                self.ns = 0;
                self.ar = 0;
            }

            const Snapshot = struct {
                pos: u16,
                first_unindexed_pos: u16,
                last_wire_pos: u16,
                compression_count: u8,
                section: Section,
                opt_added: bool,
                implicit_opt_section: bool,
                tsig_added: bool,
                first_wire_clean: bool,
                last_wire_clean: bool,
            };

            inline fn snapshot(self: *const Self) Snapshot {
                return .{
                    .pos = @intCast(self.pos),
                    .first_unindexed_pos = self.first_unindexed_pos,
                    .last_wire_pos = self.last_wire_pos,
                    .compression_count = self.compression_count,
                    .section = self.section,
                    .opt_added = self.opt_added,
                    .implicit_opt_section = self.implicit_opt_section,
                    .tsig_added = self.tsig_added,
                    .first_wire_clean = self.first_wire_clean,
                    .last_wire_clean = self.last_wire_clean,
                };
            }

            fn restore(self: *Self, s: Snapshot) void {
                if (max_compression > BUCKET_THRESHOLD and self.compression_count > BUCKET_THRESHOLD) {
                    while (self.compression_count > s.compression_count and self.compression_count > BUCKET_THRESHOLD) {
                        self.compression_count -= 1;
                        const b: u8 = @as(u8, @truncate(self.compression_hash[self.compression_count])) & BUCKET_MASK;
                        self.compression_buckets[b] = self.compression_prev[self.compression_count];
                    }
                }
                self.compression_count = s.compression_count;
                self.first_unindexed_pos = s.first_unindexed_pos;
                self.last_wire_pos = s.last_wire_pos;
                self.first_wire_clean = s.first_wire_clean;
                self.last_wire_clean = s.last_wire_clean;
                self.pos = s.pos;
                self.section = s.section;
                self.opt_added = s.opt_added;
                self.implicit_opt_section = s.implicit_opt_section;
                self.tsig_added = s.tsig_added;
            }

            pub fn setSection(self: *Self, s: Section) !void {
                if (@backingInt(s) < @backingInt(self.section)) return Error.InvalidRecordOrder;
                self.section = s;
                if (s == .additional) self.implicit_opt_section = false;
            }

            fn beginDataRecord(self: *Self) Error!void {
                if (self.tsig_added or self.implicit_opt_section) return Error.InvalidRecordOrder;
                if (self.section == .question) self.section = .answer;
            }

            // 纯 64 位字宽混合哈希：与 Wyhash 同速且不使用 u128 乘法（避免 eBPF 后端报 __multi3 错误）。
            inline fn hashWireSuffix(suffix_wire: []const u8) u16 {
                const K: u64 = 0x517cc1b727220a95;
                var h: u64 = suffix_wire.len;
                var i: usize = 0;
                while (i + 8 <= suffix_wire.len) : (i += 8) {
                    const w = mem.readInt(u64, suffix_wire[i..][0..8], .little);
                    h = (std.math.rotl(u64, h, 5) ^ w) *% K;
                }
                if (i + 4 <= suffix_wire.len) {
                    const w: u64 = mem.readInt(u32, suffix_wire[i..][0..4], .little);
                    h = (std.math.rotl(u64, h, 5) ^ w) *% K;
                    i += 4;
                }
                while (i < suffix_wire.len) : (i += 1) {
                    h = (std.math.rotl(u64, h, 5) ^ suffix_wire[i]) *% K;
                }
                const folded: u32 = @truncate(h ^ (h >> 32));
                return @truncate(folded ^ (folded >> 16));
            }

            inline fn eqlShort(a: []const u8, b: []const u8) bool {
                if (a.len != b.len) return false;
                var i: usize = 0;
                while (i + 8 <= a.len) : (i += 8) {
                    if (mem.readInt(u64, a[i..][0..8], .little) != mem.readInt(u64, b[i..][0..8], .little)) return false;
                }
                while (i < a.len) : (i += 1) {
                    if (a[i] != b[i]) return false;
                }
                return true;
            }

            fn nameMatchesWireAt(self: *const Self, pos: u16, suffix_wire: []const u8) bool {
                var read: usize = pos;
                var exp: usize = 0;
                for (0..256) |_| {
                    if (read >= self.pos) return false;
                    const len = self.buf[read];
                    if (len == 0) return exp == suffix_wire.len;
                    if (len & 0xC0 == 0xC0) {
                        if (read + 2 > self.pos) return false;
                        const target = (@as(usize, len & 0x3F) << 8) | self.buf[read + 1];
                        if (target >= read) return false;
                        read = target;
                        continue;
                    }
                    if (len > 63 or read + 1 + len > self.pos) return false;
                    const seg_len = 1 + @as(usize, len);
                    if (exp + seg_len > suffix_wire.len) return false;
                    if (!eqlShort(self.buf[read .. read + seg_len], suffix_wire[exp .. exp + seg_len])) return false;
                    exp += seg_len;
                    read += seg_len;
                }
                return false;
            }

            // 仅在目标线格式名已知不含 '.' 与 '\\' 时调用：精确字节匹配即同时证明输入无转义且大小写精确一致。
            inline fn matchesCleanWireAt(self: *const Self, wire_pos: u16, name: []const u8) bool {
                const s = if (name.len > 1 and name[name.len - 1] == '.') name[0 .. name.len - 1] else name;
                if (s.len == 0) return false;
                var r: usize = wire_pos;
                var n: usize = 0;
                var first = true;
                for (0..256) |_| {
                    if (r >= self.pos) return false;
                    const len: usize = self.buf[r];
                    if (len == 0) return !first and n == s.len;
                    if (len & 0xC0 == 0xC0) {
                        if (r + 2 > self.pos) return false;
                        const target = (@as(usize, len & 0x3F) << 8) | self.buf[r + 1];
                        if (target >= r) return false;
                        r = target;
                        continue;
                    }
                    if (len > 63 or r + 1 + len > self.pos) return false;
                    if (!first) {
                        if (n >= s.len or s[n] != '.') return false;
                        n += 1;
                    }
                    first = false;
                    if (n + len > s.len) return false;
                    if (!eqlShort(self.buf[r + 1 .. r + 1 + len], s[n .. n + len])) return false;
                    r += 1 + len;
                    n += len;
                }
                return false;
            }

            fn countRecord(self: *Self) void {
                switch (self.section) {
                    .question => self.qd += 1,
                    .answer => self.an += 1,
                    .authority => self.ns += 1,
                    .additional => self.ar += 1,
                }
            }

            inline fn ensureCapacity(self: *Self, need: usize) !void {
                const limit = self.buf.len -| self.reserved_bytes;
                if (need > limit -| self.pos) return Error.BufferTooSmall;
            }

            fn validateOptRdata(rdata: []const u8) Error!void {
                _ = try validateOptOptionsForEncode(rdata);
            }

            /// 写入 A 记录
            pub fn addARecord(self: *Self, name: []const u8, ttl: u32, ip: [4]u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.ensureCapacity(14);
                const p = self.pos;
                mem.writeInt(u16, self.buf[p..][0..2], @backingInt(Type.A), .big);
                mem.writeInt(u16, self.buf[p + 2 ..][0..2], 1, .big);
                mem.writeInt(u32, self.buf[p + 4 ..][0..4], ttl, .big);
                mem.writeInt(u16, self.buf[p + 8 ..][0..2], 4, .big);
                @memcpy(self.buf[p + 10 ..][0..4], &ip);
                self.pos = p + 14;
                self.countRecord();
            }

            /// 写入 AAAA 记录
            pub fn addAAAARecord(self: *Self, name: []const u8, ttl: u32, ip: [16]u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.ensureCapacity(26);
                const p = self.pos;
                mem.writeInt(u16, self.buf[p..][0..2], @backingInt(Type.AAAA), .big);
                mem.writeInt(u16, self.buf[p + 2 ..][0..2], 1, .big);
                mem.writeInt(u32, self.buf[p + 4 ..][0..4], ttl, .big);
                mem.writeInt(u16, self.buf[p + 8 ..][0..2], 16, .big);
                @memcpy(self.buf[p + 10 ..][0..16], &ip);
                self.pos = p + 26;
                self.countRecord();
            }

            /// 写入 CNAME 记录
            pub fn addCNAMERecord(self: *Self, name: []const u8, ttl: u32, cname: []const u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.CNAME));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeName(cname);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 写入 MX 记录
            pub fn addMXRecord(self: *Self, name: []const u8, ttl: u32, preference: u16, exchange: []const u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.MX));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeU16(preference);
                try self.writeName(exchange);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 写入 NS 记录
            pub fn addNSRecord(self: *Self, name: []const u8, ttl: u32, nsdname: []const u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.NS));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeName(nsdname);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 写入 PTR 记录
            pub fn addPTRRecord(self: *Self, name: []const u8, ttl: u32, ptrdname: []const u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.PTR));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeName(ptrdname);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            fn writeCharString(self: *Self, s: []const u8) !void {
                if (s.len > 255) return Error.InvalidRData;
                try self.ensureCapacity(1 + s.len);
                self.buf[self.pos] = @intCast(s.len);
                @memcpy(self.buf[self.pos + 1 ..][0..s.len], s);
                self.pos += 1 + s.len;
            }

            /// 写入 TXT 记录（RFC 1035 §3.3.14）。
            pub fn addTXTRecord(self: *Self, name: []const u8, ttl: u32, txt: []const u8) !void {
                if (txt.len > 0xFFFF) return Error.MessageTooLong;
                const rdlen: usize = if (txt.len == 0) 1 else txt.len + (txt.len + 254) / 255;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.TXT));
                try self.writeU16(1);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(rdlen));
                if (txt.len == 0) {
                    try self.writeCharString("");
                } else {
                    var remaining = txt;
                    while (remaining.len > 0) {
                        const chunk = @min(remaining.len, 255);
                        try self.writeCharString(remaining[0..chunk]);
                        remaining = remaining[chunk..];
                    }
                }
                self.countRecord();
            }

            /// 写入 TXT 记录，strings 为显式的多个 character-string，每段须 ≤255 字节。
            pub fn addTXTRecordStrings(self: *Self, name: []const u8, ttl: u32, strings: []const []const u8) !void {
                var rdlen: usize = 0;
                if (strings.len == 0) {
                    rdlen = 1;
                } else {
                    for (strings) |s| {
                        if (s.len > 255) return Error.InvalidRData;
                        rdlen += 1 + s.len;
                        if (rdlen > 0xFFFF) return Error.MessageTooLong;
                    }
                }
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.TXT));
                try self.writeU16(1);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(rdlen));
                if (strings.len == 0) {
                    try self.writeCharString("");
                } else {
                    for (strings) |s| try self.writeCharString(s);
                }
                self.countRecord();
            }

            /// 写入 SOA 记录
            pub fn addSOARecord(
                self: *Self,
                name: []const u8,
                ttl: u32,
                mname: []const u8,
                rname: []const u8,
                serial: u32,
                refresh: u32,
                retry: u32,
                expire: u32,
                minimum: u32,
            ) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.SOA));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeName(mname);
                try self.writeName(rname);
                try self.writeU32(serial);
                try self.writeU32(refresh);
                try self.writeU32(retry);
                try self.writeU32(expire);
                try self.writeU32(minimum);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 写入 SRV 记录
            pub fn addSRVRecord(
                self: *Self,
                name: []const u8,
                ttl: u32,
                priority: u16,
                weight: u16,
                port: u16,
                target: []const u8,
            ) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.SRV));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeU16(priority);
                try self.writeU16(weight);
                try self.writeU16(port);
                try self.writeNameRaw(target); // RFC 2782: SRV target 不得压缩
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 通用记录写入（RFC 3597）：type/class 为原始 u16，RDATA 原样写入。
            pub fn addRecordRaw(self: *Self, name: []const u8, rtype: u16, class: u16, ttl: u32, rdata: []const u8) !void {
                if (rdata.len > 0xFFFF) return Error.MessageTooLong;
                if (self.tsig_added) return Error.InvalidRecordOrder;
                const saved_res_bytes = self.reserved_bytes;
                const saved_ar = self.ar;
                const snap = self.snapshot();
                errdefer {
                    if (saved_res_bytes != 0 and self.reserved_bytes == 0) {
                        const opt_len: usize = saved_res_bytes;
                        mem.copyBackwards(
                            u8,
                            self.buf[self.buf.len - opt_len .. self.buf.len],
                            self.buf[snap.pos..][0..opt_len],
                        );
                    }
                    self.restore(snap);
                    self.reserved_bytes = saved_res_bytes;
                    self.ar = saved_ar;
                }
                if (rtype == @backingInt(Type.OPT)) {
                    if (self.opt_added) return Error.MultipleOptRecords;
                    if (self.section != .additional or self.implicit_opt_section) return Error.InvalidRecordOrder;
                    if (name.len != 0 and !mem.eql(u8, name, ".")) return Error.MalformedName;
                    try validateOptRdata(rdata);
                    self.opt_added = true;
                } else if (rtype == @backingInt(Type.TSIG)) {
                    if (self.section != .additional or self.implicit_opt_section) return Error.InvalidRecordOrder;
                    self.flushEdns();
                } else {
                    try self.beginDataRecord();
                }
                try self.writeName(name);
                try self.writeU16(rtype);
                try self.writeU16(class);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(rdata.len));
                try self.ensureCapacity(rdata.len);
                @memcpy(self.buf[self.pos..][0..rdata.len], rdata);
                self.pos += rdata.len;
                if (rtype == @backingInt(Type.TSIG)) self.tsig_added = true;
                self.countRecord();
            }

            /// 写入 DNAME 记录（RFC 6672 §2.1）：target 不得压缩，后缀可供后续记录复用。
            pub fn addDNAMERecord(self: *Self, name: []const u8, ttl: u32, target: []const u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.DNAME));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeNameRaw(target);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 写入 HINFO 记录（RFC 1035 §3.3.2 / RFC 8482）：cpu 与 os 各为一个 ≤255 字节的 character-string。
            pub fn addHINFORecord(self: *Self, name: []const u8, ttl: u32, cpu: []const u8, os: []const u8) !void {
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.HINFO));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeCharString(cpu);
                try self.writeCharString(os);
                const rdlen = @as(u16, @intCast(self.pos - rdlen_pos - 2));
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], rdlen, .big);
                self.countRecord();
            }

            /// 写入 SSHFP 记录（RFC 4255 §3.1）：fingerprint 不可为空。
            pub fn addSSHFPRecord(self: *Self, name: []const u8, ttl: u32, algorithm: u8, fp_type: u8, fingerprint: []const u8) !void {
                if (fingerprint.len == 0) return Error.InvalidRData;
                const rdlen = 2 + fingerprint.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.SSHFP));
                try self.writeU16(1);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(rdlen));
                try self.writeU8(algorithm);
                try self.writeU8(fp_type);
                try self.ensureCapacity(fingerprint.len);
                @memcpy(self.buf[self.pos..][0..fingerprint.len], fingerprint);
                self.pos += fingerprint.len;
                self.countRecord();
            }

            /// 写入 TLSA 记录（RFC 6698 §2.1）：cert_data 不可为空。
            pub fn addTLSARecord(self: *Self, name: []const u8, ttl: u32, usage: u8, selector: u8, matching_type: u8, cert_data: []const u8) !void {
                if (cert_data.len == 0) return Error.InvalidRData;
                const rdlen = 3 + cert_data.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.TLSA));
                try self.writeU16(1);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(rdlen));
                try self.writeU8(usage);
                try self.writeU8(selector);
                try self.writeU8(matching_type);
                try self.ensureCapacity(cert_data.len);
                @memcpy(self.buf[self.pos..][0..cert_data.len], cert_data);
                self.pos += cert_data.len;
                self.countRecord();
            }

            /// 写入 CDS 记录（RFC 7344 §3.1，线格式与 DS 相同）。
            pub fn addCDSRecord(self: *Self, name: []const u8, ttl: u32, key_tag: u16, algorithm: u8, digest_type: u8, digest: []const u8) !void {
                return self.addDsLike(.CDS, name, ttl, key_tag, algorithm, digest_type, digest);
            }

            /// 写入 CDNSKEY 记录（RFC 7344 §3.2，线格式与 DNSKEY 相同）。
            pub fn addCDNSKEYRecord(self: *Self, name: []const u8, ttl: u32, flags: u16, protocol: u8, algorithm: u8, public_key: []const u8) !void {
                return self.addDnskeyLike(.CDNSKEY, name, ttl, flags, protocol, algorithm, public_key);
            }

            /// 写入 CAA 记录（RFC 8659）。tag 须为 1..255 字节的 ASCII 字母数字，value 原样写入。
            pub fn addCAARecord(self: *Self, name: []const u8, ttl: u32, flags: u8, tag: []const u8, value: []const u8) !void {
                if (tag.len == 0 or tag.len > 255) return Error.InvalidRData;
                for (tag) |c| {
                    if (!std.ascii.isAlphanumeric(c)) return Error.InvalidRData;
                }
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.CAA));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen = 2 + tag.len + value.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                try self.writeU16(@intCast(rdlen));
                try self.writeU8(flags);
                try self.writeU8(@intCast(tag.len));
                try self.ensureCapacity(tag.len + value.len);
                @memcpy(self.buf[self.pos..][0..tag.len], tag);
                self.pos += tag.len;
                @memcpy(self.buf[self.pos..][0..value.len], value);
                self.pos += value.len;
                self.countRecord();
            }

            /// 写入 SVCB 记录（RFC 9460）。
            pub fn addSVCBRecord(self: *Self, name: []const u8, ttl: u32, priority: u16, target: []const u8, params: []const u8) !void {
                return self.addSvcbLike(Type.SVCB, name, ttl, priority, target, params);
            }

            /// 写入 HTTPS 记录（RFC 9460，与 SVCB 同格式）。
            pub fn addHTTPSRecord(self: *Self, name: []const u8, ttl: u32, priority: u16, target: []const u8, params: []const u8) !void {
                return self.addSvcbLike(Type.HTTPS, name, ttl, priority, target, params);
            }

            fn addSvcbLike(self: *Self, rtype: Type, name: []const u8, ttl: u32, priority: u16, target: []const u8, params: []const u8) !void {
                if (priority == 0) {
                    if (params.len != 0) return Error.InvalidRData;
                } else {
                    try validateSvcParams(params);
                }
                if (params.len > 0xFFFF) return Error.MessageTooLong;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(rtype));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeU16(priority);
                try self.writeNameRaw(target); // RFC 9460 §2.2: TargetName 不得压缩
                const rdlen = (self.pos - rdlen_pos - 2) + params.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                try self.ensureCapacity(params.len);
                @memcpy(self.buf[self.pos..][0..params.len], params);
                self.pos += params.len;
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], @intCast(rdlen), .big);
                self.countRecord();
            }

            fn writeTypeBitmap(self: *Self, types: []const u16) !void {
                if (types.len > 1) {
                    for (types[1..], types[0 .. types.len - 1]) |cur, prev| {
                        if (cur <= prev) return Error.InvalidRData;
                    }
                }
                var i: usize = 0;
                while (i < types.len) {
                    const window: u8 = @intCast(types[i] >> 8);
                    var j = i;
                    var max_off: usize = 0;
                    while (j < types.len and types[j] >> 8 == window) : (j += 1) {
                        max_off = types[j] & 0xFF;
                    }
                    const blen = max_off / 8 + 1;
                    try self.ensureCapacity(2 + blen);
                    self.buf[self.pos] = window;
                    self.buf[self.pos + 1] = @intCast(blen);
                    const bstart = self.pos + 2;
                    @memset(self.buf[bstart..][0..blen], 0);
                    var k = i;
                    while (k < j) : (k += 1) {
                        const off = types[k] & 0xFF;
                        self.buf[bstart + off / 8] |= @as(u8, 0x80) >> @intCast(off % 8);
                    }
                    self.pos += 2 + blen;
                    i = j;
                }
            }

            /// 写入 DNSKEY 记录（RFC 4034；protocol 必须为 3）。
            pub fn addDNSKEYRecord(self: *Self, name: []const u8, ttl: u32, flags: u16, protocol: u8, algorithm: u8, public_key: []const u8) !void {
                return self.addDnskeyLike(.DNSKEY, name, ttl, flags, protocol, algorithm, public_key);
            }

            fn addDnskeyLike(self: *Self, rtype: Type, name: []const u8, ttl: u32, flags: u16, protocol: u8, algorithm: u8, public_key: []const u8) !void {
                if (protocol != 3) return Error.InvalidRData;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(rtype));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen = 4 + public_key.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                try self.writeU16(@intCast(rdlen));
                try self.writeU16(flags);
                try self.writeU8(protocol);
                try self.writeU8(algorithm);
                try self.ensureCapacity(public_key.len);
                @memcpy(self.buf[self.pos..][0..public_key.len], public_key);
                self.pos += public_key.len;
                self.countRecord();
            }

            /// 写入 DS 记录（RFC 4034）。digest 不可为空。
            pub fn addDSRecord(self: *Self, name: []const u8, ttl: u32, key_tag: u16, algorithm: u8, digest_type: u8, digest: []const u8) !void {
                return self.addDsLike(.DS, name, ttl, key_tag, algorithm, digest_type, digest);
            }

            fn addDsLike(self: *Self, rtype: Type, name: []const u8, ttl: u32, key_tag: u16, algorithm: u8, digest_type: u8, digest: []const u8) !void {
                if (digest.len == 0) return Error.InvalidRData;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(rtype));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen = 4 + digest.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                try self.writeU16(@intCast(rdlen));
                try self.writeU16(key_tag);
                try self.writeU8(algorithm);
                try self.writeU8(digest_type);
                try self.ensureCapacity(digest.len);
                @memcpy(self.buf[self.pos..][0..digest.len], digest);
                self.pos += digest.len;
                self.countRecord();
            }

            /// 写入 RRSIG 记录（RFC 4034）。signer name 不压缩；labels ≤ 127 且 signature 非空。
            pub fn addRRSIGRecord(self: *Self, name: []const u8, ttl: u32, sig: Rrsig) !void {
                if (sig.labels > 127 or sig.signature.len == 0) return Error.InvalidRData;
                if (sig.signature.len > 0xFFFF) return Error.MessageTooLong;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.RRSIG));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeU16(sig.type_covered);
                try self.writeU8(sig.algorithm);
                try self.writeU8(sig.labels);
                try self.writeU32(sig.original_ttl);
                try self.writeU32(sig.expiration);
                try self.writeU32(sig.inception);
                try self.writeU16(sig.key_tag);
                try self.writeNameRaw(sig.signer); // RFC 4034 §3.1.7: 不得压缩
                const rdlen = (self.pos - rdlen_pos - 2) + sig.signature.len;
                if (rdlen > 0xFFFF) return Error.MessageTooLong;
                try self.ensureCapacity(sig.signature.len);
                @memcpy(self.buf[self.pos..][0..sig.signature.len], sig.signature);
                self.pos += sig.signature.len;
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], @intCast(rdlen), .big);
                self.countRecord();
            }

            /// 写入 NSEC 记录（RFC 4034）。next_domain 不压缩；types 非空且须升序去重。
            pub fn addNSECRecord(self: *Self, name: []const u8, ttl: u32, next_domain: []const u8, types: []const u16) !void {
                if (types.len == 0) return Error.InvalidRData;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.NSEC));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeNameRaw(next_domain); // RFC 4034 §4.1.1: 不压缩
                try self.writeTypeBitmap(types);
                if (self.pos - rdlen_pos - 2 > 0xFFFF) return Error.MessageTooLong;
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], @intCast(self.pos - rdlen_pos - 2), .big);
                self.countRecord();
            }

            /// 写入 NSEC3PARAM 记录（RFC 5155）。salt 须 ≤255 字节。
            pub fn addNSEC3PARAMRecord(self: *Self, name: []const u8, ttl: u32, hash_algorithm: u8, flags: u8, iterations: u16, salt: []const u8) !void {
                if (salt.len > 255) return Error.InvalidRData;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.NSEC3PARAM));
                try self.writeU16(1);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(5 + salt.len));
                try self.writeU8(hash_algorithm);
                try self.writeU8(flags);
                try self.writeU16(iterations);
                try self.writeU8(@intCast(salt.len));
                try self.ensureCapacity(salt.len);
                @memcpy(self.buf[self.pos..][0..salt.len], salt);
                self.pos += salt.len;
                self.countRecord();
            }

            /// 写入 NSEC3 记录（RFC 5155）。salt ≤255 字节，next_hashed_owner 须 1..255 字节；types 须升序。
            pub fn addNSEC3Record(self: *Self, name: []const u8, ttl: u32, n3: Nsec3) !void {
                if (n3.salt.len > 255 or n3.next_hashed_owner.len == 0 or n3.next_hashed_owner.len > 255) return Error.InvalidRData;
                if (n3.hash_algorithm == 1 and n3.next_hashed_owner.len != 20) return Error.InvalidRData;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.beginDataRecord();
                try self.writeName(name);
                try self.writeU16(@backingInt(Type.NSEC3));
                try self.writeU16(1);
                try self.writeU32(ttl);
                const rdlen_pos = self.pos;
                try self.writeU16(0);
                try self.writeU8(n3.hash_algorithm);
                try self.writeU8(n3.flags);
                try self.writeU16(n3.iterations);
                try self.writeU8(@intCast(n3.salt.len));
                try self.ensureCapacity(n3.salt.len);
                @memcpy(self.buf[self.pos..][0..n3.salt.len], n3.salt);
                self.pos += n3.salt.len;
                try self.writeU8(@intCast(n3.next_hashed_owner.len));
                try self.ensureCapacity(n3.next_hashed_owner.len);
                @memcpy(self.buf[self.pos..][0..n3.next_hashed_owner.len], n3.next_hashed_owner);
                self.pos += n3.next_hashed_owner.len;
                try self.writeTypeBitmap(n3.types);
                if (self.pos - rdlen_pos - 2 > 0xFFFF) return Error.MessageTooLong;
                mem.writeInt(u16, self.buf[rdlen_pos..][0..2], @intCast(self.pos - rdlen_pos - 2), .big);
                self.countRecord();
            }

            /// 写入 Question（必须先于所有 RR 及非 question 分区设置）
            pub fn addQuestion(self: *Self, qname: []const u8, qtype: Type, qclass: u16) !void {
                if (self.tsig_added or self.section != .question or self.an != 0 or self.ns != 0 or self.ar != 0) {
                    return Error.InvalidRecordOrder;
                }
                const snap = self.snapshot();
                errdefer self.restore(snap);
                try self.writeName(qname);
                try self.ensureCapacity(4);
                const p = self.pos;
                mem.writeInt(u16, self.buf[p..][0..2], @backingInt(qtype), .big);
                mem.writeInt(u16, self.buf[p + 2 ..][0..2], qclass, .big);
                self.pos = p + 4;
                self.qd += 1;
            }

            /// 从已解析请求报文 `msg_buf` 中直接回显一条 `Question`（支持压缩或未压缩 QNAME）。
            pub inline fn addQuestionFrom(self: *Self, msg_buf: []const u8, q: Question) Error!void {
                if (max_compression == 0) return self.addQuestionFromInline(msg_buf, q);
                return self.addQuestionFromOutOfLine(msg_buf, q);
            }

            noinline fn addQuestionFromOutOfLine(self: *Self, msg_buf: []const u8, q: Question) Error!void {
                return self.addQuestionFromInline(msg_buf, q);
            }

            inline fn addQuestionFromInline(self: *Self, msg_buf: []const u8, q: Question) Error!void {
                if (self.tsig_added or self.section != .question or self.an != 0 or self.ns != 0 or self.ar != 0) {
                    return Error.InvalidRecordOrder;
                }
                const snap = self.snapshot();
                errdefer self.restore(snap);

                // 首名且请求 QNAME 无压缩指针时单趟完成标签校验与转义字符检测（XDP 同址改写免拷贝，零栈缓冲）。
                if ((max_compression == 0 or (self.compression_count == 0 and self.first_unindexed_pos == 0)) and
                    msg_buf.len >= MESSAGE_POINTER_FLOOR and msg_buf.len <= 0xFFFF and
                    q.name_pos >= MESSAGE_POINTER_FLOOR and q.qname_end_pos > q.name_pos and q.qname_end_pos <= msg_buf.len)
                {
                    const raw = msg_buf[q.name_pos..q.qname_end_pos];
                    if (raw.len <= MAX_NAME_LENGTH) {
                        var scan: usize = 0;
                        var is_clean = true;
                        const uncompressed = while (scan < raw.len) {
                            const llen = raw[scan];
                            if (llen == 0) break (scan + 1 == raw.len);
                            if (llen > 63 or scan + 1 + llen >= raw.len) break false;
                            for (raw[scan + 1 ..][0..llen]) |ch| {
                                if (ch == '.' or ch == '\\' or ch < 0x21 or ch > 0x7E) is_clean = false;
                            }
                            scan += 1 + llen;
                        } else false;

                        if (uncompressed) {
                            const wire_len = raw.len;
                            try self.ensureCapacity(wire_len + 4);
                            const start = self.pos;
                            const dst = self.buf[start..][0..wire_len];
                            const d_addr = @intFromPtr(dst.ptr);
                            const s_addr = @intFromPtr(raw.ptr);
                            if (d_addr < s_addr) {
                                mem.copyForwards(u8, dst, raw);
                            } else if (d_addr > s_addr) {
                                mem.copyBackwards(u8, dst, raw);
                            }
                            const p = start + wire_len;
                            mem.writeInt(u16, self.buf[p..][0..2], @backingInt(q.qtype), .big);
                            mem.writeInt(u16, self.buf[p + 2 ..][0..2], q.qclass, .big);
                            self.pos = p + 4;
                            if (wire_len > 1 and start <= MAX_POINTER_OFFSET) {
                                if (self.first_unindexed_pos == 0) {
                                    self.first_unindexed_pos = @intCast(start);
                                    self.first_wire_clean = is_clean;
                                }
                                self.last_wire_pos = @intCast(start);
                                self.last_wire_clean = is_clean;
                            }
                            self.qd += 1;
                            return;
                        }
                    }
                }

                try self.addQuestionNameCompressed(msg_buf, q.name_pos, q.qname_end_pos);
                try self.ensureCapacity(4);
                const p = self.pos;
                mem.writeInt(u16, self.buf[p..][0..2], @backingInt(q.qtype), .big);
                mem.writeInt(u16, self.buf[p + 2 ..][0..2], q.qclass, .big);
                self.pos = p + 4;
                self.qd += 1;
            }

            noinline fn copyPrefixOverlapSafe(dst: []u8, src: []const u8) void {
                const d_addr = @intFromPtr(dst.ptr);
                const s_addr = @intFromPtr(src.ptr);
                if (d_addr < s_addr) {
                    mem.copyForwards(u8, dst, src);
                } else if (d_addr > s_addr) {
                    mem.copyBackwards(u8, dst, src);
                }
            }

            noinline fn addQuestionNameCompressed(self: *Self, msg_buf: []const u8, name_pos: usize, qname_end_pos: usize) Error!void {
                if (max_compression == 0) {
                    var cur = NameCursor.initInMessage(msg_buf, name_pos);
                    const start = self.pos;
                    const cap = self.buf.len -| self.reserved_bytes;
                    var wpos: usize = 0;
                    var prefix_len: usize = 0;
                    var prefix_flushed = false;
                    while (try cur.step(false, true, false)) |lbl| {
                        if (!prefix_flushed) {
                            if (cur.jumps == 0) {
                                prefix_len += 1 + lbl.len;
                                wpos = prefix_len;
                                continue;
                            }
                            prefix_flushed = true;
                            if (start + prefix_len <= cap and prefix_len > 0) {
                                copyPrefixOverlapSafe(self.buf[start..][0..prefix_len], msg_buf[name_pos..][0..prefix_len]);
                            }
                        }
                        if (start + wpos + 1 + lbl.len <= cap) {
                            self.buf[start + wpos] = @intCast(lbl.len);
                            for (lbl, 0..) |b, k| self.buf[start + wpos + 1 + k] = b;
                        }
                        wpos += 1 + lbl.len;
                    }
                    if (cur.wire_end != qname_end_pos) return Error.InvalidOffset;
                    try self.ensureCapacity(wpos + 1);
                    if (!prefix_flushed and prefix_len > 0) {
                        copyPrefixOverlapSafe(self.buf[start..][0..prefix_len], msg_buf[name_pos..][0..prefix_len]);
                    }
                    self.buf[start + wpos] = 0;
                    self.pos = start + wpos + 1;
                    if (wpos > 0) self.recordWrittenName(start, isWireClean(self.buf[start .. start + wpos]));
                    return;
                }

                const wire: *[MAX_NAME_LENGTH]u8 = self.wire_scratch[0..MAX_NAME_LENGTH];
                var cur = NameCursor.initInMessage(msg_buf, name_pos);
                var wpos: usize = 0;
                var n_labels: usize = 0;
                while (try cur.step(false, true, false)) |lbl| {
                    n_labels += 1;
                    wire[wpos] = @intCast(lbl.len);
                    for (lbl, 0..) |b, k| wire[wpos + 1 + k] = b;
                    wpos += 1 + lbl.len;
                }
                if (cur.wire_end != qname_end_pos) return Error.InvalidOffset;
                wire[wpos] = 0;
                try self.writeDecodedWire(wire, .{ .wire_len = @intCast(wpos + 1), .n_labels = @intCast(n_labels) }, true);
            }

            pub inline fn setEdns(self: *Self, edns: Edns) !void {
                return self.setEdnsPtr(&edns);
            }

            pub fn setEdnsPtr(self: *Self, edns: *const Edns) !void {
                if (self.tsig_added) return Error.InvalidRecordOrder;
                if (self.opt_added) return Error.MultipleOptRecords;
                const opt_len = try edns.wireLen();
                try self.ensureCapacity(opt_len);
                try encodeOptRecord(self.buf[self.buf.len - opt_len .. self.buf.len], edns);
                self.opt_added = true;
                self.reserved_bytes = @intCast(opt_len);
            }

            pub fn updateEdns(self: *Self, edns: Edns) !void {
                if (self.reserved_bytes == 0) return Error.InvalidRecordOrder;
                const opt_len = try edns.wireLen();
                if (opt_len > self.buf.len -| self.pos) return Error.BufferTooSmall;
                try encodeOptRecord(self.buf[self.buf.len - opt_len .. self.buf.len], &edns);
                self.reserved_bytes = @intCast(opt_len);
            }

            pub fn flushEdns(self: *Self) void {
                if (self.reserved_bytes != 0) {
                    const opt_len: usize = self.reserved_bytes;
                    const explicit_additional = (self.section == .additional) and !self.implicit_opt_section;
                    self.reserved_bytes = 0;
                    self.section = .additional;
                    self.implicit_opt_section = !explicit_additional;
                    const tail_start = self.buf.len - opt_len;
                    if (self.pos != tail_start) {
                        mem.copyForwards(u8, self.buf[self.pos..][0..opt_len], self.buf[tail_start..self.buf.len]);
                    }
                    self.pos += opt_len;
                    self.ar += 1;
                }
            }

            inline fn slicesOverlap(a: []const u8, b: []const u8) bool {
                return a.len > 0 and b.len > 0 and
                    @intFromPtr(a.ptr) < @intFromPtr(b.ptr) + b.len and
                    @intFromPtr(b.ptr) < @intFromPtr(a.ptr) + a.len;
            }

            fn encodeOptRecord(dest: []u8, edns: *const Edns) Error!void {
                if (dest.len < 11 or dest.len - 11 > 0xFFFF) return Error.InvalidRData;
                if ((edns.preserve_raw_options and slicesOverlap(dest, edns.options_raw)) or
                    slicesOverlap(dest, edns.extra_options))
                {
                    return Error.BufferTooSmall;
                }

                // 预先暂存至多 16B ECS 地址与 32B Server Cookie，使 XDP 原地改写报文（dest 与 query 重叠）不会踩踏源切片。
                var ecs_addr_buf: [16]u8 = undefined;
                var ecs_addr_len: usize = 0;
                if (edns.ecs) |ecs| {
                    ecs_addr_len = (@as(usize, ecs.source_prefix) + 7) / 8;
                    if (ecs.address.len < ecs_addr_len or ecs_addr_len > ecs_addr_buf.len) return Error.MalformedECS;
                    @memcpy(ecs_addr_buf[0..ecs_addr_len], ecs.address[0..ecs_addr_len]);
                }
                var cookie_srv_buf: [32]u8 = undefined;
                var cookie_srv_len: usize = 0;
                if (edns.cookie) |cookie| {
                    cookie_srv_len = cookie.server.len;
                    if (cookie_srv_len > cookie_srv_buf.len) return Error.MalformedCookie;
                    @memcpy(cookie_srv_buf[0..cookie_srv_len], cookie.server);
                }

                dest[0] = 0;
                mem.writeInt(u16, dest[1..3], @backingInt(Type.OPT), .big);
                mem.writeInt(u16, dest[3..5], edns.udp_payload_size, .big);
                const flags: u32 = (if (edns.dnssec_ok) @as(u32, 0x8000) else 0) | @as(u32, edns.z_flags);
                const ttl = (@as(u32, edns.extended_rcode) << 24) |
                    (@as(u32, edns.version) << 16) | flags;
                mem.writeInt(u32, dest[5..9], ttl, .big);
                const rdlen: u16 = @intCast(dest.len - 11);
                mem.writeInt(u16, dest[9..11], rdlen, .big);

                var pos: usize = 11;
                if (edns.ecs) |ecs| {
                    if (pos + 8 + ecs_addr_len > dest.len) return Error.MalformedECS;
                    mem.writeInt(u16, dest[pos..][0..2], @backingInt(OptionCode.ECS), .big);
                    mem.writeInt(u16, dest[pos + 2 ..][0..2], @intCast(4 + ecs_addr_len), .big);
                    mem.writeInt(u16, dest[pos + 4 ..][0..2], ecs.family, .big);
                    dest[pos + 6] = ecs.source_prefix;
                    dest[pos + 7] = ecs.scope_prefix;
                    pos += 8;
                    @memcpy(dest[pos..][0..ecs_addr_len], ecs_addr_buf[0..ecs_addr_len]);
                    if (ecs_addr_len > 0) {
                        const rem: u3 = @intCast(ecs.source_prefix % 8);
                        if (rem != 0) dest[pos + ecs_addr_len - 1] &= @as(u8, 0xFF) << @intCast(8 - @as(u4, rem));
                    }
                    pos += ecs_addr_len;
                }
                if (edns.cookie) |cookie| {
                    const opt_len = 8 + cookie_srv_len;
                    if (pos + 4 + opt_len > dest.len) return Error.MalformedCookie;
                    mem.writeInt(u16, dest[pos..][0..2], @backingInt(OptionCode.COOKIE), .big);
                    mem.writeInt(u16, dest[pos + 2 ..][0..2], @intCast(opt_len), .big);
                    pos += 4;
                    @memcpy(dest[pos..][0..8], &cookie.client);
                    pos += 8;
                    @memcpy(dest[pos..][0..cookie_srv_len], cookie_srv_buf[0..cookie_srv_len]);
                    pos += cookie_srv_len;
                }
                if (edns.preserve_raw_options and edns.options_raw.len > 0) {
                    var it = edns.optionsIterator();
                    while (try it.next()) |opt| {
                        if (opt.code == .ECS or opt.code == .COOKIE) continue;
                        if (pos + 4 + opt.data.len > dest.len) return Error.InvalidRData;
                        mem.writeInt(u16, dest[pos..][0..2], @backingInt(opt.code), .big);
                        mem.writeInt(u16, dest[pos + 2 ..][0..2], @intCast(opt.data.len), .big);
                        pos += 4;
                        @memcpy(dest[pos..][0..opt.data.len], opt.data);
                        pos += opt.data.len;
                    }
                }
                if (edns.extra_options.len > 0) {
                    if (pos + edns.extra_options.len > dest.len) return Error.InvalidRData;
                    @memcpy(dest[pos..][0..edns.extra_options.len], edns.extra_options);
                    pos += edns.extra_options.len;
                }
                if (pos != dest.len) return Error.InvalidRData;
            }

            fn flushReservedEdns(self: *Self) bool {
                if (self.reserved_bytes != 0) {
                    const opt_len: usize = self.reserved_bytes;
                    self.reserved_bytes = 0;
                    self.section = .additional;
                    self.implicit_opt_section = false;
                    const tail_start = self.buf.len - opt_len;
                    if (self.pos != tail_start) {
                        mem.copyForwards(u8, self.buf[self.pos..][0..opt_len], self.buf[tail_start..self.buf.len]);
                    }
                    self.pos += opt_len;
                    self.ar += 1;
                    return true;
                }
                return false;
            }

            pub fn addOptRecord(self: *Self, edns: Edns) !void {
                if (self.tsig_added) return Error.InvalidRecordOrder;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                if (self.opt_added) return Error.MultipleOptRecords;
                const opt_len = try edns.wireLen();
                try self.ensureCapacity(opt_len);
                try encodeOptRecord(self.buf[self.pos..][0..opt_len], &edns);
                const explicit_additional = (self.section == .additional) and !self.implicit_opt_section;
                self.opt_added = true;
                try self.setSection(.additional);
                self.implicit_opt_section = !explicit_additional;
                self.pos += opt_len;
                self.countRecord();
            }

            pub fn addOptRecordRaw(self: *Self, udp_payload_size: u16, ttl: u32, options: []const u8) !void {
                if (options.len > 0xFFFF) return Error.MessageTooLong;
                if (self.tsig_added) return Error.InvalidRecordOrder;
                const snap = self.snapshot();
                errdefer self.restore(snap);
                if (self.opt_added) return Error.MultipleOptRecords;
                try validateOptRdata(options);
                const explicit_additional = (self.section == .additional) and !self.implicit_opt_section;
                self.opt_added = true;
                try self.setSection(.additional);
                self.implicit_opt_section = !explicit_additional;

                try self.writeU8(0);
                try self.writeU16(@backingInt(Type.OPT));
                try self.writeU16(udp_payload_size);
                try self.writeU32(ttl);
                try self.writeU16(@intCast(options.len));
                try self.ensureCapacity(options.len);
                @memcpy(self.buf[self.pos..][0..options.len], options);
                self.pos += options.len;
                self.countRecord();
            }

            fn insertCompressionEntry(self: *Self, h: u16, pos: usize) void {
                if (max_compression == 0 or self.compression_count >= max_compression or pos > MAX_POINTER_OFFSET) return;
                const bucket: u8 = if (BUCKET_COUNT > 0) @as(u8, @truncate(h)) & BUCKET_MASK else 0;
                const idx = self.compression_count;
                if (BUCKET_COUNT > 0 and idx == BUCKET_THRESHOLD) {
                    self.compression_buckets = @splat(EMPTY_BUCKET);
                    for (0..BUCKET_THRESHOLD) |j| {
                        const b: u8 = @as(u8, @truncate(self.compression_hash[j])) & BUCKET_MASK;
                        self.compression_prev[j] = self.compression_buckets[b];
                        self.compression_buckets[b] = @intCast(j);
                    }
                }
                const prev = if (BUCKET_COUNT > 0 and idx >= BUCKET_THRESHOLD) self.compression_buckets[bucket] else EMPTY_BUCKET;
                self.compression_hash[idx] = h;
                self.compression_pos[idx] = @intCast(pos);
                self.compression_prev[idx] = prev;
                if (BUCKET_COUNT > 0 and idx >= BUCKET_THRESHOLD) {
                    self.compression_buckets[bucket] = idx;
                }
                self.compression_count = idx + 1;
            }

            inline fn flushFirstUnindexed(self: *Self) void {
                if (max_compression == 0 or self.first_unindexed_pos == 0) return;
                const start: usize = self.first_unindexed_pos;
                self.first_unindexed_pos = 0;
                if (start >= self.pos) return;
                var end = start;
                while (end < self.pos and self.buf[end] != 0) {
                    const len: usize = self.buf[end];
                    if (len > 63 or end + 1 + len >= self.pos) return;
                    end += 1 + len;
                }
                if (end >= self.pos or self.buf[end] != 0) return;
                const wire_no_root = self.buf[start..end];
                var off: usize = 0;
                while (off < wire_no_root.len) {
                    const pos = start + off;
                    if (pos > MAX_POINTER_OFFSET or self.compression_count >= max_compression) break;
                    self.insertCompressionEntry(hashWireSuffix(wire_no_root[off..]), pos);
                    off += 1 + @as(usize, wire_no_root[off]);
                }
            }

            inline fn registerWireSuffixes(
                self: *Self,
                wire_no_root_len: usize,
                max_labels: usize,
                start: usize,
                use_cached: bool,
            ) void {
                if (max_compression == 0) return;
                const wire_no_root = self.wire_scratch[0..wire_no_root_len];
                var off: usize = 0;
                var k: usize = 0;
                while (off < wire_no_root.len and k < max_labels) : (k += 1) {
                    const pos = start + off;
                    if (pos > MAX_POINTER_OFFSET or self.compression_count >= max_compression) return;
                    const h = if (use_cached and k < 16)
                        self.hash_scratch[k]
                    else
                        hashWireSuffix(wire_no_root[off..]);
                    self.insertCompressionEntry(h, pos);
                    off += 1 + @as(usize, wire_no_root[off]);
                }
            }

            fn isWireClean(wire_no_root: []const u8) bool {
                var off: usize = 0;
                while (off < wire_no_root.len) {
                    const llen: usize = wire_no_root[off];
                    for (wire_no_root[off + 1 .. off + 1 + llen]) |b| {
                        if (b == '.' or b == '\\') return false;
                    }
                    off += 1 + llen;
                }
                return true;
            }

            fn recordWrittenName(self: *Self, start: usize, is_clean: bool) void {
                if (start > MAX_POINTER_OFFSET) return;
                if (self.first_unindexed_pos == 0 and self.compression_count == 0) {
                    self.first_unindexed_pos = @intCast(start);
                    self.first_wire_clean = is_clean;
                }
                self.last_wire_pos = @intCast(start);
                self.last_wire_clean = is_clean;
            }

            fn writeDecodedWire(
                self: *Self,
                wire: *const [MAX_NAME_LENGTH]u8,
                decoded: CompactDecodedName,
                allow_compress: bool,
            ) Error!void {
                if (decoded.n_labels == 0) {
                    try self.ensureCapacity(1);
                    self.buf[self.pos] = 0;
                    self.pos += 1;
                    return;
                }

                const wire_no_root = wire[0 .. decoded.wire_len - 1];

                if (max_compression == 0 or (self.compression_count == 0 and self.first_unindexed_pos == 0)) {
                    const start = self.pos;
                    try self.ensureCapacity(decoded.wire_len);
                    @memcpy(self.buf[start..][0..decoded.wire_len], wire[0..decoded.wire_len]);
                    self.pos = start + decoded.wire_len;
                    self.recordWrittenName(start, isWireClean(wire_no_root));
                    return;
                }

                if (self.first_unindexed_pos != 0) self.flushFirstUnindexed();

                const start = self.pos;

                if (max_compression > 0 and allow_compress and self.compression_count > 0) {
                    var off: usize = 0;
                    var k: usize = 0;
                    while (off < wire_no_root.len) : (k += 1) {
                        const suffix = wire_no_root[off..];
                        const suffix_hash = hashWireSuffix(suffix);
                        if (k < 16) self.hash_scratch[k] = suffix_hash;

                        var matched_pos: ?u16 = null;
                        if (BUCKET_COUNT == 0 or self.compression_count <= BUCKET_THRESHOLD) {
                            for (0..self.compression_count) |idx| {
                                if (self.compression_hash[idx] == suffix_hash) {
                                    const entry_pos = self.compression_pos[idx];
                                    if (self.nameMatchesWireAt(entry_pos, suffix)) {
                                        matched_pos = entry_pos;
                                        break;
                                    }
                                }
                            }
                        } else {
                            const bucket: u8 = @as(u8, @truncate(suffix_hash)) & BUCKET_MASK;
                            var idx = self.compression_buckets[bucket];
                            while (idx != EMPTY_BUCKET) : (idx = self.compression_prev[idx]) {
                                if (self.compression_hash[idx] == suffix_hash) {
                                    const entry_pos = self.compression_pos[idx];
                                    if (self.nameMatchesWireAt(entry_pos, suffix)) {
                                        matched_pos = entry_pos;
                                        break;
                                    }
                                }
                            }
                        }

                        if (matched_pos) |target_pos| {
                            const prefix_bytes: usize = off;
                            try self.ensureCapacity(prefix_bytes + 2);
                            if (prefix_bytes > 0) {
                                @memcpy(self.buf[start..][0..prefix_bytes], wire[0..prefix_bytes]);
                            }
                            self.buf[start + prefix_bytes] = 0xC0 | @as(u8, @intCast(target_pos >> 8));
                            self.buf[start + prefix_bytes + 1] = @as(u8, @intCast(target_pos & 0xFF));
                            self.pos = start + prefix_bytes + 2;
                            self.registerWireSuffixes(wire_no_root.len, k, start, true);
                            const is_clean = isWireClean(wire_no_root);
                            if (prefix_bytes > 0 and start <= MAX_POINTER_OFFSET) {
                                self.last_wire_pos = @intCast(start);
                                self.last_wire_clean = is_clean;
                            } else {
                                self.last_wire_pos = target_pos;
                                self.last_wire_clean = is_clean;
                            }
                            return;
                        }
                        off += 1 + @as(usize, wire_no_root[off]);
                    }

                    try self.ensureCapacity(decoded.wire_len);
                    @memcpy(self.buf[start..][0..decoded.wire_len], wire[0..decoded.wire_len]);
                    self.pos = start + decoded.wire_len;
                    self.registerWireSuffixes(wire_no_root.len, decoded.n_labels, start, true);
                    self.recordWrittenName(start, isWireClean(wire_no_root));
                    return;
                }

                try self.ensureCapacity(decoded.wire_len);
                @memcpy(self.buf[start..][0..decoded.wire_len], wire[0..decoded.wire_len]);
                self.pos = start + decoded.wire_len;
                self.registerWireSuffixes(wire_no_root.len, decoded.n_labels, start, false);
                self.recordWrittenName(start, isWireClean(wire_no_root));
            }

            inline fn emitPointer(self: *Self, target_pos: u16) Error!void {
                try self.ensureCapacity(2);
                const p = self.pos;
                self.buf[p] = 0xC0 | @as(u8, @intCast(target_pos >> 8));
                self.buf[p + 1] = @truncate(target_pos);
                self.pos = p + 2;
            }

            inline fn tryWriteDirectPlainName(self: *Self, name: []const u8) Error!bool {
                const s = if (name.len > 1 and name[name.len - 1] == '.') name[0 .. name.len - 1] else name;
                if (s.len == 0) return Error.MalformedName;
                if (s.len + 2 > MAX_NAME_LENGTH or s.len + 2 > (self.buf.len -| self.reserved_bytes) -| self.pos) {
                    return false;
                }
                const start = self.pos;
                var out = start + 1;
                var len_slot = start;
                var llen: usize = 0;
                for (s) |b| {
                    if (b == '\\') return false;
                    if (b == '.') {
                        if (llen == 0) return Error.MalformedName;
                        if (llen > 63) return Error.LabelTooLong;
                        self.buf[len_slot] = @intCast(llen);
                        len_slot = out;
                        out += 1;
                        llen = 0;
                    } else {
                        self.buf[out] = b;
                        out += 1;
                        llen += 1;
                    }
                }
                if (llen == 0) return Error.MalformedName;
                if (llen > 63) return Error.LabelTooLong;
                self.buf[len_slot] = @intCast(llen);
                self.buf[out] = 0;
                self.pos = out + 1;
                self.recordWrittenName(start, true);
                return true;
            }

            inline fn writeNameSlow(self: *Self, name: []const u8, allow_compress: bool) Error!void {
                if (max_compression == 0) {
                    const start = self.pos;
                    const cap = self.buf.len -| self.reserved_bytes;
                    const decoded = try decodePresentationSlice(name, self.buf[start..cap]);
                    self.pos = start + decoded.wire_len;
                    if (decoded.n_labels > 0) {
                        self.recordWrittenName(start, isWireClean(self.buf[start .. start + decoded.wire_len - 1]));
                    }
                    return;
                }
                const wire: *[MAX_NAME_LENGTH]u8 = self.wire_scratch[0..MAX_NAME_LENGTH];
                const decoded = try decodePresentationCompact(name, wire);
                return self.writeDecodedWire(wire, decoded, allow_compress);
            }

            /// 写入域名，支持压缩指针（基于线格式后缀统一支持普通名与 RFC 1035 §5.1 转义名压缩）。
            inline fn writeName(self: *Self, name: []const u8) !void {
                if (name.len == 0 or (name.len == 1 and name[0] == '.')) {
                    try self.ensureCapacity(1);
                    self.buf[self.pos] = 0;
                    self.pos += 1;
                    return;
                }

                // 同名 RRset / QNAME 快路径：直接与已写出的线格式名比对，零解码零栈缓冲直发 2 字节指针。
                if (self.last_wire_clean and self.last_wire_pos != 0 and self.matchesCleanWireAt(self.last_wire_pos, name)) {
                    return self.emitPointer(self.last_wire_pos);
                }
                if (self.first_wire_clean and self.first_unindexed_pos != 0 and
                    self.first_unindexed_pos != self.last_wire_pos and
                    self.matchesCleanWireAt(self.first_unindexed_pos, name))
                {
                    const target = self.first_unindexed_pos;
                    try self.emitPointer(target);
                    self.last_wire_pos = target;
                    self.last_wire_clean = true;
                    return;
                }

                if (max_compression == 0 or (self.compression_count == 0 and self.first_unindexed_pos == 0)) {
                    if (try self.tryWriteDirectPlainName(name)) return;
                }

                return self.writeNameSlow(name, true);
            }

            /// 写入完整展开、不压缩的域名（用于 SRV target、DNAME target、SVCB/HTTPS TargetName、
            /// RRSIG signer、NSEC next_domain 等 RFC 规定不得压缩的域名字段）。
            fn writeNameRaw(self: *Self, name: []const u8) !void {
                if (name.len == 0 or (name.len == 1 and name[0] == '.')) {
                    try self.ensureCapacity(1);
                    self.buf[self.pos] = 0;
                    self.pos += 1;
                    return;
                }
                if (max_compression == 0 or (self.compression_count == 0 and self.first_unindexed_pos == 0)) {
                    if (try self.tryWriteDirectPlainName(name)) return;
                }
                return self.writeNameSlow(name, false);
            }

            fn writeU8(self: *Self, val: u8) !void {
                try self.ensureCapacity(1);
                self.buf[self.pos] = val;
                self.pos += 1;
            }

            fn writeU16(self: *Self, val: u16) !void {
                try self.ensureCapacity(2);
                mem.writeInt(u16, self.buf[self.pos..][0..2], val, .big);
                self.pos += 2;
            }

            fn writeU32(self: *Self, val: u32) !void {
                try self.ensureCapacity(4);
                mem.writeInt(u32, self.buf[self.pos..][0..4], val, .big);
                self.pos += 4;
            }

            fn encodeFinalFrame(self: *Self, header: Header) []u8 {
                const h_bytes = header.encode();
                @memcpy(self.buf[0..12], &h_bytes);
                if (self.prefix_len == 2) {
                    mem.writeInt(u16, self.dest[0..2], @intCast(self.pos), .big);
                    return self.dest[0 .. 2 + self.pos];
                }
                return self.buf[0..self.pos];
            }

            pub fn finish(self: *Self, header: Header) []u8 {
                _ = self.flushReservedEdns();
                var h = header;
                h.qdcount = self.qd;
                h.ancount = self.an;
                h.nscount = self.ns;
                h.arcount = self.ar;
                return self.encodeFinalFrame(h);
            }

            pub fn finishRaw(self: *Self, header: Header) []u8 {
                const flushed_opt = self.flushReservedEdns();
                var h = header;
                if (flushed_opt) h.arcount +|= 1;
                return self.encodeFinalFrame(h);
            }

            pub fn finishTcp(self: *Self, header: Header) Error![]u8 {
                if (self.prefix_len != 2) return Error.InvalidRecordOrder;
                return self.finish(header);
            }
        };
    }
};

test "Message.Builder caps effective buffer at 65535 even with larger dest" {
    // DNS 报文上限 65535；偏移/压缩指针以 u16 计。即使调用方给了 >64KB 缓冲区，
    // 写入也必须止于 65535，否则压缩表 pos 的 u16 @intCast 会 panic/UB。
    const dest = try std.testing.allocator.alloc(u8, 70000);
    defer std.testing.allocator.free(dest);
    var builder = try Message.Builder.init(dest);
    const big = try std.testing.allocator.alloc(u8, 65530);
    defer std.testing.allocator.free(big);
    @memset(big, 0);
    // 该记录会使 pos 超过 65535 -> 必须以 BufferTooSmall 拒绝，而非成功写入。
    try std.testing.expectError(error.BufferTooSmall, builder.addRecordRaw("", 1, 1, 0, big));
}

test "Parser and Builder share the 255-including-root name limit (RFC 1035 2.3.4)" {
    const MessageParser = @import("parser.zig").MessageParser;
    // 3×63 + 1×61 标签：线格式 = 64*3 + 62 + 1(根) = 255 -> 双方都必须接受；
    // 末标签改成 62 -> 256 -> 双方都必须拒绝。
    // 两侧规则若不一致，解析得到的 QNAME 就可能无法原样回显（权威/递归的常见路径）。
    const S = struct {
        fn dotted(out: []u8, last: usize) []const u8 {
            var pos: usize = 0;
            for (0..3) |_| {
                @memset(out[pos..][0..63], 'a');
                out[pos + 63] = '.';
                pos += 64;
            }
            @memset(out[pos..][0..last], 'b');
            return out[0 .. pos + last];
        }
    };

    var name_buf: [512]u8 = undefined;
    const ok_name = S.dotted(&name_buf, 61);

    // Builder 接受 255，且写出的线格式恰为 255 字节。
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion(ok_name, .A, 1);
    try std.testing.expectEqual(@as(usize, 12 + 255 + 4), builder.pos);

    // 该报文能被解析回来，名字一致（解析 -> 重建的闭环）。
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    const q = (try parser.nextQuestion()).?;
    try std.testing.expect(try parser.nameEqualsAt(q.name_pos, ok_name));

    // 256 在构造侧同样是 NameTooLong（解析侧见 parser.zig 的对应测试）。
    var long_buf: [512]u8 = undefined;
    const too_long = S.dotted(&long_buf, 62);
    var builder2 = try Message.Builder.init(&buf);
    try std.testing.expectError(error.NameTooLong, builder2.addQuestion(too_long, .A, 1));
}

test "Message.Builder.init rejects buffer too small for header" {
    // 缓冲区不足 12 字节无法容纳 header；init 必须报错而非在 finish 时越界写。
    var buf: [8]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, Message.Builder.init(&buf));
}

test "Message.Builder setSection rejects backward move" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.setSection(.additional);
    // 分区只能向后推进；回退是调用方误用，须返回 error 而非 UB。
    try std.testing.expectError(error.InvalidRecordOrder, builder.setSection(.authority));
}

test "Message.Builder addQuestion after answer returns error" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addARecord("example.com", 60, .{ 1, 2, 3, 4 });
    // Question 必须先于所有 RR；晚加是误用，须返回 error 而非 UB。
    try std.testing.expectError(error.InvalidRecordOrder, builder.addQuestion("example.com", .A, 1));
}

test "Message.Builder addQuestion" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addQuestion("example.com", .A, 1);

    const header = Header{ .id = 1, .rd = 1, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 1, .ancount = 0, .nscount = 0, .arcount = 0 };
    const packet = builder.finish(header);

    // 验证: Header(12) + Name(13) + Type(2) + Class(2) = 29
    try std.testing.expectEqual(@as(usize, 29), packet.len);
}

test "Message.Builder addARecord" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addARecord("example.com", 3600, [_]u8{ 192, 0, 2, 1 });

    const header = Header{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 1, .nscount = 0, .arcount = 0 };
    const packet = builder.finish(header);

    // 12(header) + 13(name) + 2(type) + 2(class) + 4(ttl) + 2(rdlen) + 4(rdata) = 39
    try std.testing.expectEqual(@as(usize, 39), packet.len);
}

test "Message.Builder compression pointer" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 写入相同域名两次，第二次应使用压缩指针
    try builder.addARecord("example.com", 3600, [_]u8{ 192, 0, 2, 1 });
    const pos1 = builder.pos;
    try builder.addARecord("example.com", 3600, [_]u8{ 192, 0, 2, 2 });
    const pos2 = builder.pos;

    // 第二次写入应短 11 字节 (压缩指针 2 字节 vs 完整域名 13 字节)
    // 2(ptr) + 2+2+4+2+4 = 16 vs 13(name) + 2+2+4+2+4 = 27，差 11
    try std.testing.expectEqual(@as(usize, 16), pos2 - pos1);
}

test "Message.Builder compresses shared suffix" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 第一条 owner "example.com" 展开写入（偏移 12）。
    try builder.addARecord("example.com", 3600, [_]u8{ 192, 0, 2, 1 });
    // 第二条 owner "www.example.com" 应压缩共享后缀：写 "www" 标签 + 指向 example.com 的指针。
    const pos1 = builder.pos;
    const name2_off = pos1;
    try builder.addARecord("www.example.com", 3600, [_]u8{ 192, 0, 2, 2 });
    const pos2 = builder.pos;

    // owner 名字应为 "www"(4) + 指针(2) = 6 字节，而非完整 17 字节。
    // 记录其余固定部分 2+2+4+2+4 = 14 字节。
    try std.testing.expectEqual(@as(usize, 6 + 14), pos2 - pos1);

    // 且必须能正确解析回完整域名。
    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });
    var parser = MessageParser.init(packet);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("example.com", try parser.formatNameAt(12, &nbuf));
    try std.testing.expectEqualStrings("www.example.com", try parser.formatNameAt(name2_off, &nbuf));
}

test "Message.Builder compresses shorter shared suffix (com)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // "example.com" 展开写入，表中含 example.com@12 与 com@20。
    try builder.addARecord("example.com", 3600, [_]u8{ 192, 0, 2, 1 });
    // "other.com" 与前者仅共享 "com"：整名/次长后缀均不匹配，应缩短到 "com" 命中。
    const name2_off = builder.pos;
    const pos1 = builder.pos;
    try builder.addARecord("other.com", 3600, [_]u8{ 192, 0, 2, 2 });
    const pos2 = builder.pos;

    // owner = "other"(6) + 指向 com 的指针(2) = 8 字节；其余固定 14 字节。
    try std.testing.expectEqual(@as(usize, 8 + 14), pos2 - pos1);

    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });
    var parser = MessageParser.init(packet);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("other.com", try parser.formatNameAt(name2_off, &nbuf));
}

test "Message.Builder registers prefixes of compressed names" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // "example.com" 展开写入。
    try builder.addARecord("example.com", 3600, [_]u8{ 192, 0, 2, 1 });
    // "www.example.com" 压缩为 "www" + 指针；此处新写出的 www.example.com 本身
    // 也必须进表，否则下面的 foo.www.example.com 只能指向 example.com。
    const www_off = builder.pos;
    try builder.addARecord("www.example.com", 3600, [_]u8{ 192, 0, 2, 2 });

    const pos1 = builder.pos;
    try builder.addARecord("foo.www.example.com", 3600, [_]u8{ 192, 0, 2, 3 });
    // owner = "foo"(4) + 指向 www.example.com 的指针(2) = 6 字节；固定部分 14。
    // 未登记前缀时只能指向 example.com，owner 会是 "foo"+"www"+指针 = 10 字节。
    try std.testing.expectEqual(@as(usize, 6 + 14), builder.pos - pos1);
    // 指针确实指向 www.example.com 的起点。
    try std.testing.expectEqual(@as(u16, 0xC000 | @as(u16, @intCast(www_off))), mem.readInt(u16, buf[pos1 + 4 ..][0..2], .big));

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("www.example.com", try parser.formatNameAt(www_off, &nbuf));
    try std.testing.expectEqualStrings("foo.www.example.com", try parser.formatNameAt(pos1, &nbuf));
}

test "Message.Builder compression table survives more than 32 distinct suffixes" {
    // 32 槽的老表在 NSEC 链 / 大量胶水这类多名字应答里很快填满，之后所有名字整名展开。
    const MessageParser = @import("parser.zig").MessageParser;
    const dest = try std.testing.allocator.alloc(u8, 8192);
    defer std.testing.allocator.free(dest);
    var builder = try Message.Builder.init(dest);

    // 40 个互不相同的二级域，每个占 2 个后缀槽（nsN.example / example）——
    // 前 32 个之后老实现的表已满。
    var name_buf: [64]u8 = undefined;
    for (0..40) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "ns{d}.zone{d}.example", .{ i, i });
        try builder.addARecord(name, 60, [_]u8{ 10, 0, 0, @intCast(i) });
    }

    // 复用第 39 个域名：表未满则应压缩成 2 字节指针（owner 6+14=20 -> 2+14=16）。
    const last = try std.fmt.bufPrint(&name_buf, "ns39.zone39.example", .{});
    const pos1 = builder.pos;
    try builder.addARecord(last, 60, [_]u8{ 10, 0, 1, 1 });
    try std.testing.expectEqual(@as(usize, 2 + 14), builder.pos - pos1);

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("ns39.zone39.example", try parser.formatNameAt(pos1, &nbuf));
}

test "Message.Builder compresses NS rdata name (RFC 1035 type)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // owner "example.com" 写在偏移 12 并入表；NS rdata "ns1.example.com"
    // 应压缩共享后缀 -> "ns1"(4) + 指向 example.com 的指针(2) = 6 字节。
    try builder.setSection(.authority);
    try builder.addNSRecord("example.com", 3600, "ns1.example.com");

    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });

    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    try std.testing.expectEqual(@as(u16, 6), rr.rdlength); // 压缩后仅 6 字节

    const rdata = try parser.parseRData(rr);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("ns1.example.com", try rdata.NS.str(&nbuf));
}

test "Message.Builder does not compress SRV target (RFC 2782)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 先写 A 记录令 "example.com" 入表；SRV target 与之共享后缀，
    // 但 RFC 2782 规定 SRV target 不得压缩 -> 必须完整展开。
    try builder.addARecord("example.com", 3600, .{ 1, 2, 3, 4 });
    try builder.setSection(.authority);
    try builder.addSRVRecord("service.example.com", 3600, 10, 20, 5060, "sipserver.example.com");

    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });

    var parser = MessageParser.init(packet);
    try parser.skipResourceRecords(1); // 跳过 A 记录
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    // rdata = prio/weight/port(6) + 完整 "sipserver.example.com"(23) = 29，未压缩
    try std.testing.expectEqual(@as(u16, 29), rr.rdlength);

    const rdata = try parser.parseRData(rr);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("sipserver.example.com", try rdata.SRV.target.str(&nbuf));
}

test "Message.Builder addTXTRecord auto-splits long text into character-strings" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [1024]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 300 字节文本 -> 必须切成 255 + 45 两段（RFC 1035 §3.3.14）。
    var long: [300]u8 = undefined;
    @memset(&long, 'x');
    try builder.addTXTRecord("example.com", 60, &long);

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    const rdata = try parser.parseRData(rr);
    var it = rdata.TXT.iterator();
    try std.testing.expectEqual(@as(usize, 255), (try it.next()).?.len);
    try std.testing.expectEqual(@as(usize, 45), (try it.next()).?.len);
    try std.testing.expect((try it.next()) == null);
}

test "Message.Builder addTXTRecordStrings writes explicit multiple strings" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addTXTRecordStrings("example.com", 60, &[_][]const u8{ "v=spf1", "include:_spf.example.com" });

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    const rdata = try parser.parseRData(rr);
    var it = rdata.TXT.iterator();
    try std.testing.expectEqualStrings("v=spf1", (try it.next()).?);
    try std.testing.expectEqualStrings("include:_spf.example.com", (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "Message.Builder addTXTRecordStrings rejects segment over 255 bytes" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    var big: [256]u8 = undefined;
    @memset(&big, 'a');
    try std.testing.expectError(error.InvalidRData, builder.addTXTRecordStrings("example.com", 60, &[_][]const u8{&big}));
    try std.testing.expectError(error.InvalidRData, builder.addHINFORecord("example.com", 60, &big, "linux"));
    try std.testing.expectError(error.InvalidRData, builder.addHINFORecord("example.com", 60, "x86", &big));
}

test "Message.Builder addRecordRaw writes unknown type verbatim (RFC 3597)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // CAA (type 257) 尚未在本库建模；服务器须能原样服务其 RDATA（RFC 3597 §3）。
    const caa_rdata = [_]u8{ 0x00, 0x05, 'i', 's', 's', 'u', 'e' };
    try builder.addRecordRaw("example.com", 257, 1, 3600, &caa_rdata);

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    try std.testing.expectEqual(@as(u16, 257), @backingInt(rr.rtype));
    try std.testing.expectEqual(@as(u16, 1), rr.class);
    try std.testing.expectEqual(@as(u32, 3600), rr.ttl);
    try std.testing.expectEqualSlices(u8, &caa_rdata, rr.rdata);
}

test "Message.Builder addRecordRaw supports non-IN class (CH)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // CH TXT version.bind 这类查询需要非 IN class。class=3 (CH), type=16 (TXT)。
    try builder.addRecordRaw("version.bind", 16, 3, 0, "\x08zigdns/1");

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    try std.testing.expectEqual(@as(u16, 3), rr.class); // CH
    try std.testing.expectEqual(@as(u16, 16), @backingInt(rr.rtype));
}

test "Message.Builder addCAARecord round-trips (RFC 8659)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addCAARecord("example.com", 3600, 0, "issue", "ca.example.net");

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    try std.testing.expectEqual(@as(u16, 257), @backingInt(rr.rtype));
    const rd = try parser.parseRData(rr);
    try std.testing.expectEqual(@as(u8, 0), rd.CAA.flags);
    try std.testing.expectEqualStrings("issue", rd.CAA.tag);
    try std.testing.expectEqualStrings("ca.example.net", rd.CAA.value);
}

test "Message.Builder addCAARecord rejects empty/oversized tag" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try std.testing.expectError(error.InvalidRData, builder.addCAARecord("example.com", 3600, 0, "", "x"));
    var big: [256]u8 = undefined;
    @memset(&big, 'a');
    try std.testing.expectError(error.InvalidRData, builder.addCAARecord("example.com", 3600, 0, &big, "x"));
}

test "Message.Builder addSVCBRecord rejects out-of-order SvcParams (RFC 9460)" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    const params = "\x00\x03\x00\x00" ++ "\x00\x01\x00\x00"; // key 3 然后 key 1，递减非法
    try std.testing.expectError(error.InvalidRData, builder.addSVCBRecord("svc.example.com", 3600, 1, "svc.example.com", params));
}

test "Message.Builder addHTTPSRecord round-trips with uncompressed target (RFC 9460)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // 先写一条同后缀 A 记录，验证 SVCB/HTTPS target 不被压缩。
    try builder.addARecord("example.com", 60, .{ 1, 2, 3, 4 });
    // SvcParams: key=3(port) len=2 value=443
    const params = "\x00\x03\x00\x02\x01\xBB";
    try builder.addHTTPSRecord("example.com", 3600, 1, "svc.example.com", params);

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    try parser.skipResourceRecords(1); // 跳过 A
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    try std.testing.expectEqual(@as(u16, 65), @backingInt(rr.rtype));
    const rd = try parser.parseRData(rr);
    try std.testing.expectEqual(@as(u16, 1), rd.HTTPS.priority);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("svc.example.com", try rd.HTTPS.target.str(&nbuf));
    var it = rd.HTTPS.iterator();
    const p = (try it.next()).?;
    try std.testing.expectEqual(@as(u16, 3), p.key);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0xBB }, p.value);
}

test "Message.Builder addDNSKEYRecord round-trips and links via keyTag" {
    const MessageParser = @import("parser.zig").MessageParser;
    const keyTag = @import("rdata.zig").keyTag;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addDNSKEYRecord("example.com", 3600, 257, 3, 8, "ABCD");
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    try std.testing.expectEqual(@as(u16, 48), @backingInt(rr.rtype));
    const rd = try parser.parseRData(rr);
    try std.testing.expectEqual(@as(u16, 257), rd.DNSKEY.flags);
    try std.testing.expectEqualStrings("ABCD", rd.DNSKEY.public_key);
    // key tag 由整段 RDATA 计算，应与手工核算一致
    try std.testing.expectEqual(keyTag("\x01\x01\x03\x08ABCD"), keyTag(rr.rdata));
}

test "Message.Builder addDSRecord round-trips" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addDSRecord("example.com", 3600, 0x3039, 8, 2, "\xde\xad\xbe\xef");
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rd = try parser.parseRData((try rrs.next()).?);
    try std.testing.expectEqual(@as(u16, 0x3039), rd.DS.key_tag);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad, 0xbe, 0xef }, rd.DS.digest);
}

test "Message.Builder addRRSIGRecord keeps signer uncompressed (RFC 4034)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // 先写同后缀 A 记录令 example.com 入压缩表，验证 signer 不被压缩。
    try builder.addARecord("example.com", 60, .{ 1, 2, 3, 4 });
    try builder.addRRSIGRecord("example.com", 3600, .{
        .type_covered = 1,
        .algorithm = 8,
        .labels = 2,
        .original_ttl = 3600,
        .expiration = 0x5f000000,
        .inception = 0x5e000000,
        .key_tag = 0x3039,
        .signer = "example.com",
        .signature = "SIG!",
    });
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    try parser.skipResourceRecords(1);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    const rd = try parser.parseRData(rr);
    try std.testing.expectEqual(@as(u16, 1), rd.RRSIG.type_covered);
    try std.testing.expectEqual(@as(u16, 0x3039), rd.RRSIG.key_tag);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("example.com", try rd.RRSIG.signer.str(&nbuf));
    try std.testing.expectEqualStrings("SIG!", rd.RRSIG.signature);
    // signer 未压缩：signer(13) + signature(4) = 17；固定字段 18 -> rdlen 35
    try std.testing.expectEqual(@as(u16, 35), rr.rdlength);
}

test "Message.Builder addNSECRecord rejects unsorted types (guards OOB)" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // 未排序输入若不校验会越界写并发出损坏位图；属于 RDATA 输入非法，必须报 InvalidRData。
    try std.testing.expectError(error.InvalidRData, builder.addNSECRecord("example.com", 3600, "a.example.com", &[_]u16{ 47, 1 }));
    // 重复类型同样非法（须严格升序）。
    try std.testing.expectError(error.InvalidRData, builder.addNSECRecord("example.com", 3600, "a.example.com", &[_]u16{ 1, 1 }));
    // NSEC3 同样返回 InvalidRData，不与分区状态机 InvalidRecordOrder 混用。
    const sha1_hash: [20]u8 = @splat(1);
    try std.testing.expectError(error.InvalidRData, builder.addNSEC3Record("example.com", 3600, .{
        .hash_algorithm = 1,
        .flags = 0,
        .iterations = 0,
        .salt = "",
        .next_hashed_owner = &sha1_hash,
        .types = &[_]u16{ 15, 1 },
    }));
    try std.testing.expectError(error.InvalidRData, builder.addNSEC3Record("example.com", 3600, .{
        .hash_algorithm = 1,
        .flags = 0,
        .iterations = 0,
        .salt = "",
        .next_hashed_owner = &sha1_hash,
        .types = &[_]u16{ 1, 1 },
    }));
}

test "Message.Builder addNSECRecord writes type bitmap (RFC 4034)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // 类型须升序：A(1), MX(15), RRSIG(46), NSEC(47)
    try builder.addNSECRecord("example.com", 3600, "a.example.com", &[_]u16{ 1, 15, 46, 47 });
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rd = try parser.parseRData((try rrs.next()).?);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("a.example.com", try rd.NSEC.next_domain.str(&nbuf));
    var it = rd.NSEC.types.iterator();
    try std.testing.expectEqual(@as(u16, 1), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 15), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 46), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 47), (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "Message.Builder addNSEC3Record and addNSEC3PARAMRecord round-trip (RFC 5155)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addNSEC3PARAMRecord("example.com", 0, 1, 0, 10, "\xaa\xbb\xcc\xdd");
    try builder.addNSEC3Record("example.com", 3600, .{
        .hash_algorithm = 1,
        .flags = 1,
        .iterations = 10,
        .salt = "\xaa\xbb\xcc\xdd",
        .next_hashed_owner = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14", // SHA-1 = 20 字节
        .types = &[_]u16{ 1, 15 },
    });
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(2);
    const rd1 = try parser.parseRData((try rrs.next()).?);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd }, rd1.NSEC3PARAM.salt);
    const rd2 = try parser.parseRData((try rrs.next()).?);
    try std.testing.expectEqual(@as(u16, 10), rd2.NSEC3.iterations);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 }, rd2.NSEC3.next_hashed_owner);
    var it = rd2.NSEC3.types.iterator();
    try std.testing.expectEqual(@as(u16, 1), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 15), (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "Message.Builder addNSEC3Record rejects non-20-byte SHA-1 hash (RFC 5155)" {
    // SHA-1（算法 1）哈希须 20 字节；5 字节须在构造端即拒绝，避免发出解析器会拒的记录。
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try std.testing.expectError(error.InvalidRData, builder.addNSEC3Record("example.com", 3600, .{
        .hash_algorithm = 1,
        .flags = 0,
        .iterations = 0,
        .salt = "",
        .next_hashed_owner = "\x01\x02\x03\x04\x05",
        .types = &[_]u16{},
    }));
}

test "Message.Builder addMXRecord" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addMXRecord("example.com", 3600, 10, "mail.example.com");

    const header = Header{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 1, .nscount = 0, .arcount = 0 };
    const packet = builder.finish(header);

    // exchange "mail.example.com" 压缩共享后缀 -> "mail"(5) + 指针(2) = 7（而非完整 18）。
    // 12 + 13 (example.com) + 10 (fixed) + 2 (pref) + 7 (mail + ptr) = 44
    try std.testing.expectEqual(@as(usize, 44), packet.len);

    // 压缩后仍能正确解析 exchange 域名。
    var parser = MessageParser.init(packet);
    var rrs = parser.resourceRecords(1);
    const rr = (try rrs.next()).?;
    const rdata = try parser.parseRData(rr);
    try std.testing.expectEqual(@as(u16, 10), rdata.MX.preference);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("mail.example.com", try rdata.MX.exchange.str(&nbuf));
}

test "Message.Builder returns BufferTooSmall on short destination" {
    var buf: [20]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try std.testing.expectError(error.BufferTooSmall, builder.addQuestion("example.com", .A, 1));
}

test "Message.Builder finish auto-counts sections" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addQuestion("example.com", .A, 1);
    try builder.addARecord("example.com", 60, .{ 1, 2, 3, 4 });
    try builder.addARecord("example.com", 60, .{ 5, 6, 7, 8 });
    try builder.setSection(.authority);
    try builder.addNSRecord("example.com", 60, "ns1.example.com");
    try builder.setSection(.additional);
    try builder.addARecord("ns1.example.com", 60, .{ 9, 9, 9, 9 });

    // 传入全 0 计数，finish 应自动回填正确值
    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });

    const msg = try Message.parse(packet);
    try std.testing.expectEqual(@as(u16, 1), msg.header.qdcount);
    try std.testing.expectEqual(@as(u16, 2), msg.header.ancount);
    try std.testing.expectEqual(@as(u16, 1), msg.header.nscount);
    try std.testing.expectEqual(@as(u16, 1), msg.header.arcount);

    // 结构可被完整遍历
    var parser = MessageParser.init(packet);
    try parser.skipQuestions(msg.header.qdcount);
    try parser.skipResourceRecords(msg.header.ancount + msg.header.nscount);
    const rr = (try parser.nextRR()).?;
    try std.testing.expectEqual(@as(u32, 60), rr.ttl);
}

test "Message.Builder failed add is atomic (enables TC truncation)" {
    // 缓冲区仅够放下 question + 第一条 A 记录，第二条应失败且不破坏已写内容。
    var buf: [45]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addQuestion("example.com", .A, 1); // 12 + 13 + 4 = 29
    try builder.addARecord("example.com", 60, .{ 1, 2, 3, 4 }); // 压缩后 2 + 12 = 14 -> pos=43

    const pos_before = builder.pos;
    const an_before = builder.an;

    // 第二条放不下 -> BufferTooSmall，且必须原子回滚
    try std.testing.expectError(error.BufferTooSmall, builder.addARecord("example.com", 60, .{ 5, 6, 7, 8 }));
    try std.testing.expectEqual(pos_before, builder.pos);
    try std.testing.expectEqual(an_before, builder.an);

    // 服务器此时置 TC=1 并正常收尾，得到有效的截断报文
    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 1,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });
    const msg = try Message.parse(packet);
    try std.testing.expectEqual(@as(u1, 1), msg.header.tc);
    try std.testing.expectEqual(@as(u16, 1), msg.header.qdcount);
    try std.testing.expectEqual(@as(u16, 1), msg.header.ancount);
}

test "Message.Builder finishTcp on UDP builder returns error (no UB)" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf); // UDP: prefix_len=0
    try builder.addQuestion("example.com", .A, 1);
    const h = Header{ .id = 1, .rd = 0, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 };
    try std.testing.expectError(error.InvalidRecordOrder, builder.finishTcp(h));
}

test "Message.Builder failed addOptRecord restores section (atomicity)" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // 坏 ECS 使 addOptRecord 失败；它内部已切到 additional，须原子回滚 section。
    try std.testing.expectError(error.MalformedECS, builder.addOptRecord(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0 } },
    }));
    // 若 section 未回滚（卡在 additional），此处会 InvalidRecordOrder。
    try builder.setSection(.authority);
}

test "Message TCP framing round-trip" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.initTcp(&buf);

    try builder.addQuestion("example.com", .A, 1);
    try builder.addARecord("example.com", 60, .{ 93, 184, 216, 34 });

    const frame = try builder.finishTcp(.{
        .id = 0x1234,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });

    // 前 2 字节为大端长度前缀，等于其后 DNS 报文长度
    const prefix_len = mem.readInt(u16, frame[0..2], .big);
    try std.testing.expectEqual(@as(usize, prefix_len), frame.len - 2);

    // parseTcp 应剥离前缀并正确解析
    const msg = try Message.parseTcp(frame);
    try std.testing.expectEqual(@as(u16, 0x1234), msg.header.id);
    try std.testing.expectEqual(@as(u16, 1), msg.header.qdcount);
    try std.testing.expectEqual(@as(u16, 1), msg.header.ancount);
}

test "Message.parse rejects buffer larger than 65535 (DNS message max)" {
    const big = try std.testing.allocator.alloc(u8, 65536);
    defer std.testing.allocator.free(big);
    @memset(big, 0);
    try std.testing.expectError(error.MessageTooLong, Message.parse(big));
}

test "Message.parseTcpFrame reports frame length for TCP pipelining (RFC 7766)" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.initTcp(&buf);
    try builder.addQuestion("example.com", .A, 1);
    const frame = try builder.finishTcp(.{ .id = 0x1234, .rd = 0, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    // 模拟同一 TCP 流里 frame 之后紧跟另一条报文的字节。
    var stream: [600]u8 = undefined;
    @memcpy(stream[0..frame.len], frame);
    stream[frame.len] = 0xAB; // 下一条报文的起始字节（不应被本次消费）

    const parsed = try Message.parseTcpFrame(stream[0 .. frame.len + 1]);
    try std.testing.expectEqual(frame.len, parsed.frame_len);
    try std.testing.expectEqual(@as(u16, 0x1234), parsed.message.header.id);
}

test "Message.Builder compresses name at maximum pointer offset 0x3FFF" {
    const MessageParser = @import("parser.zig").MessageParser;
    const dest = try std.testing.allocator.alloc(u8, 17000);
    defer std.testing.allocator.free(dest);
    var builder = try Message.Builder.init(dest);

    // 用一条 root-owner 记录把 pos 精确推进到 0x3FFF=16383。
    // pos: 12 -> writeName("")=+1 -> +10 固定 -> +rdlen。令 23+rdlen=16383。
    const filler = try std.testing.allocator.alloc(u8, 16360);
    defer std.testing.allocator.free(filler);
    @memset(filler, 0);
    try builder.addRecordRaw("", 1, 1, 0, filler);
    try std.testing.expectEqual(@as(usize, 16383), builder.pos);

    // owner "a.bc" 写在偏移 16383（可被 14 位指针寻址）。
    try builder.addARecord("a.bc", 60, .{ 1, 2, 3, 4 });
    // 第二次同名：必须压缩为指向 16383 的指针，而非写完整域名。
    const pos1 = builder.pos;
    try builder.addARecord("a.bc", 60, .{ 5, 6, 7, 8 });
    const delta = builder.pos - pos1;
    // 压缩 owner(2) + 固定 14 = 16；未压缩会是 owner(6)+14 = 20。
    try std.testing.expectEqual(@as(usize, 16), delta);

    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 1, .opcode = 0, .qr = 1, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    var parser = MessageParser.init(packet);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("a.bc", try parser.formatNameAt(16383, &nbuf));
}

test "Message.parseTcp rejects truncated frame" {
    // 前缀声称 100 字节，实际不足
    var buf: [10]u8 = undefined;
    mem.writeInt(u16, buf[0..2], 100, .big);
    try std.testing.expectError(error.PacketTooShort, Message.parseTcp(&buf));
}

test "Message.Builder addOptRecord with cookie round-trips (RFC 7873)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{
        .udp_payload_size = 1232,
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "\xaa\xbb\xcc\xdd\xee\xff\x11\x22" },
    });
    const packet = builder.finish(.{ .id = 1, .rd = 1, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    try parser.skipQuestions(1);
    const cookie = (try parser.findCookie(1)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &cookie.client);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 }, cookie.server);
}

test "Message.Builder addOptRecord with client-only cookie" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{ .cookie = .{ .client = .{ 8, 7, 6, 5, 4, 3, 2, 1 }, .server = "" } });
    const packet = builder.finish(.{ .id = 1, .rd = 1, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    try parser.skipQuestions(1);
    const cookie = (try parser.findCookie(1)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 8, 7, 6, 5, 4, 3, 2, 1 }, &cookie.client);
    try std.testing.expectEqual(@as(usize, 0), cookie.server.len);
}

test "Message.Builder addOptRecord rejects invalid server cookie length" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // server cookie 4 字节：非空但 <8，非法（RFC 7873）
    try std.testing.expectError(error.MalformedCookie, builder.addOptRecord(.{
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "\x01\x02\x03\x04" },
    }));
}

test "Edns.fromOpt decodes cookie alongside ECS" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0, 2 } },
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "" },
    });
    const packet = builder.finish(.{ .id = 1, .rd = 1, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    try parser.skipQuestions(1);
    const opt = (try parser.findOptRecord(1)).?;
    const edns = try Edns.fromOpt(opt);
    try std.testing.expectEqual(@as(u16, 1), edns.ecs.?.family);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &edns.cookie.?.client);
}

test "Edns.fromOpt decodes payload size, version, DO flag and ECS" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{
        .udp_payload_size = 4096,
        .dnssec_ok = true,
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0, 2 } },
    });
    const packet = builder.finish(.{ .id = 1, .rd = 1, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    const msg = try Message.parse(packet);
    var parser = MessageParser.init(packet);
    try parser.skipQuestions(msg.header.qdcount);
    const opt = (try parser.findOptRecord(msg.header.arcount)).?;

    const edns = try Edns.fromOpt(opt);
    try std.testing.expectEqual(@as(u16, 4096), edns.udp_payload_size);
    try std.testing.expectEqual(@as(u8, 0), edns.version);
    try std.testing.expectEqual(@as(u8, 0), edns.extended_rcode);
    try std.testing.expect(edns.dnssec_ok);
    try std.testing.expectEqual(@as(u16, 1), edns.ecs.?.family);
    try std.testing.expectEqual(@as(u8, 24), edns.ecs.?.source_prefix);
}

test "MessageParser findEdns rejects multiple OPT records (RFC 6891)" {
    const MessageParser = @import("parser.zig").MessageParser;
    // 非法报文必须手工拼字节：Builder 本身已拒绝写第二个 OPT（见下一条测试），
    // 用它构造这个 fixture 就等于用被测约束去证明另一处约束。
    var packet: [64]u8 = undefined;
    @memset(packet[0..12], 0);
    var pos: usize = 12;
    inline for (.{ 1232, 4096 }) |udp_size| {
        packet[pos] = 0; // 根 owner
        pos += 1;
        mem.writeInt(u16, packet[pos..][0..2], @backingInt(Type.OPT), .big);
        mem.writeInt(u16, packet[pos + 2 ..][0..2], udp_size, .big);
        mem.writeInt(u32, packet[pos + 4 ..][0..4], 0, .big);
        mem.writeInt(u16, packet[pos + 8 ..][0..2], 0, .big); // RDLENGTH=0
        pos += 10;
    }

    var parser = MessageParser.init(packet[0..pos]);
    try std.testing.expectError(error.MultipleOptRecords, parser.findEdns(2));
}

test "Message.Builder rejects a second OPT record (RFC 6891 6.1.1)" {
    // 只用 Builder 的服务端不得发出自家严格解析路径会判 FORMERR 的报文。
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{ .udp_payload_size = 1232 });

    const snap_pos = builder.pos;
    const snap_ar = builder.ar;
    try std.testing.expectError(error.MultipleOptRecords, builder.addOptRecord(.{ .udp_payload_size = 4096 }));
    try std.testing.expectError(error.MultipleOptRecords, builder.addOptRecordRaw(4096, 0, &[_]u8{}));
    // 失败必须完全原子：pos 与计数都不动。
    try std.testing.expectEqual(snap_pos, builder.pos);
    try std.testing.expectEqual(snap_ar, builder.ar);

    const packet = builder.finish(.{ .id = 1, .rd = 1, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });
    const msg = try Message.parse(packet);
    try std.testing.expectEqual(@as(u16, 1), msg.header.arcount);
    var parser = MessageParser.init(packet);
    try parser.skipQuestions(msg.header.qdcount);
    try std.testing.expectEqual(@as(u16, 1232), (try parser.findEdns(msg.header.arcount)).?.opt.class);
}

test "Message.Builder addRecordRaw cannot smuggle in a second OPT" {
    // addRecordRaw 接受原始 u16 type，若不认 41 就是绕过 addOptRecord 检查的后门：
    // 仍能发出自家 findEdns 判 MultipleOptRecords 的报文。
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addOptRecord(.{ .udp_payload_size = 1232 });

    const snap_pos = builder.pos;
    const snap_ar = builder.ar;
    try std.testing.expectError(error.MultipleOptRecords, builder.addRecordRaw("", @backingInt(Type.OPT), 4096, 0, &[_]u8{}));
    try std.testing.expectEqual(snap_pos, builder.pos);
    try std.testing.expectEqual(snap_ar, builder.ar);

    // 反向：先用 addRecordRaw 写 OPT，再走 addOptRecord 同样要被挡住。
    var builder2 = try Message.Builder.init(&buf);
    try builder2.setSection(.additional);
    try builder2.addRecordRaw("", @backingInt(Type.OPT), 1232, 0, &[_]u8{});
    try std.testing.expectError(error.MultipleOptRecords, builder2.addOptRecord(.{ .udp_payload_size = 4096 }));
    try std.testing.expectError(error.MultipleOptRecords, builder2.addRecordRaw("", @backingInt(Type.OPT), 4096, 0, &[_]u8{}));

    // 非 OPT 类型不受影响，可以写任意多条。
    try builder2.addRecordRaw("example.com", 99, 1, 60, "\x01\x02");
    try builder2.addRecordRaw("example.com", 99, 1, 60, "\x03\x04");
}

test "Message.Builder addOptRecord with ECS round-trips" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{
        .udp_payload_size = 4096,
        .dnssec_ok = true,
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0, 2 } },
    });

    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 0,
        .opcode = 0,
        .qr = 0,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });

    const msg = try Message.parse(packet);
    try std.testing.expectEqual(@as(u16, 1), msg.header.qdcount);
    try std.testing.expectEqual(@as(u16, 0), msg.header.ancount);
    try std.testing.expectEqual(@as(u16, 1), msg.header.arcount);

    var parser = MessageParser.init(packet);
    try parser.skipQuestions(msg.header.qdcount);
    try parser.skipResourceRecords(msg.header.ancount + msg.header.nscount);

    const opt = (try parser.findOptRecord(msg.header.arcount)).?;
    try std.testing.expectEqual(Type.OPT, opt.rtype);
    try std.testing.expectEqual(@as(u16, 4096), opt.class); // UDP payload size
    try std.testing.expect((opt.ttl & 0x8000) != 0); // DO flag
    try std.testing.expectEqual(@as(u8, 0), @as(u8, @truncate(opt.ttl >> 16))); // version 0

    const ecs = (try parser.findECS(msg.header.arcount)).?;
    try std.testing.expectEqual(@as(u16, 1), ecs.family);
    try std.testing.expectEqual(@as(u8, 24), ecs.source_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2 }, ecs.address);
}

test "Message.Builder addOptRecord without ECS (bare EDNS)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    try builder.addOptRecord(.{ .udp_payload_size = 1232 });

    const packet = builder.finish(.{
        .id = 1,
        .rd = 1,
        .tc = 0,
        .aa = 0,
        .opcode = 0,
        .qr = 0,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });
    const msg = try Message.parse(packet);
    try std.testing.expectEqual(@as(u16, 1), msg.header.arcount);

    var parser = MessageParser.init(packet);
    try parser.skipQuestions(msg.header.qdcount);
    const opt = (try parser.findOptRecord(msg.header.arcount)).?;
    try std.testing.expectEqual(@as(u16, 1232), opt.class);
    try std.testing.expectEqual(@as(u16, 0), opt.rdlength); // 无选项
    try std.testing.expect((opt.ttl & 0x8000) == 0); // 未设 DO
}

test "Message.Builder writeEcsOption masks address bits beyond prefix (RFC 7871)" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addQuestion("example.com", .A, 1);
    // IPv4 prefix=20 -> 3 字节地址，末字节仅高 4 位有效，低 4 位必须清零。
    // 提供 0xFF 末字节，编码后必须被掩成 0xF0（RFC 7871 §7.1.3 MUST）。
    try builder.addOptRecord(.{
        .ecs = .{ .family = 1, .source_prefix = 20, .scope_prefix = 0, .address = &[_]u8{ 192, 168, 0xFF } },
    });
    const packet = builder.finish(.{ .id = 1, .rd = 0, .tc = 0, .aa = 0, .opcode = 0, .qr = 0, .rcode = 0, .z = 0, .ra = 0, .qdcount = 0, .ancount = 0, .nscount = 0, .arcount = 0 });

    var parser = MessageParser.init(packet);
    try parser.skipQuestions(1);
    const ecs = (try parser.findECS(1)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 168, 0xF0 }, ecs.address);
}

test "Message.Builder writeEcsOption rejects invalid scope_prefix (RFC 7871)" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // IPv4 scope_prefix=200 (>32) 非法
    try std.testing.expectError(error.MalformedECS, builder.addOptRecord(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 200, .address = &[_]u8{ 192, 0, 2 } },
    }));
}

test "Message.Builder addOptRecord rejects invalid ECS" {
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    // IPv4 prefix=24 需 3 字节，但只给 2 字节
    try std.testing.expectError(error.MalformedECS, builder.addOptRecord(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0 } },
    }));
    // 失败后应原子回滚：pos 回到初始 header 之后
    try std.testing.expectEqual(@as(usize, 12), builder.pos);
    try std.testing.expectEqual(@as(u16, 0), builder.ar);
}

test "Message.Builder compression verifies bytes on hash collision" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 第一条：owner "foo.example" 展开写入（偏移 12），触发惰性入表后篡改压缩项 hash
    try builder.addARecord("foo.example", 60, .{ 1, 1, 1, 1 });
    builder.flushFirstUnindexed();

    // 伪造 hash 碰撞：把所有压缩项的 hash 改成 "bar.example" 线格式后缀的 hash，
    // 但它们的 pos 仍指向 "foo.example"/"example"。
    const collide = Message.Builder.hashWireSuffix("\x03bar\x07example");
    for (builder.compression_hash[0..builder.compression_count]) |*h| h.* = collide;

    // 第二条：owner "bar.example" —— hash 命中被篡改项，但字节不符，
    // 必须写完整名字而非坏指针（偏移 39 开始）。
    try builder.addARecord("bar.example", 60, .{ 2, 2, 2, 2 });

    const packet = builder.finish(.{
        .id = 1,
        .rd = 0,
        .tc = 0,
        .aa = 1,
        .opcode = 0,
        .qr = 1,
        .rcode = 0,
        .z = 0,
        .ra = 0,
        .qdcount = 0,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    });

    var parser = MessageParser.init(packet);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("foo.example", try parser.formatNameAt(12, &nbuf));
    // 若压缩守卫失效，此处会跟随坏指针得到 "foo.example"
    try std.testing.expectEqualStrings("bar.example", try parser.formatNameAt(39, &nbuf));
}

test "Message.Builder addARecord guards final RDATA copy" {
    // "example.com" A 记录需要 39 字节；所有带守卫的写入到 pos=35。
    // 36 字节缓冲区恰好让守卫写入通过，仅最后 4 字节 RDATA 拷贝越界。
    // 修复前：Debug 下 panic，ReleaseFast 下静默越界写。
    var buf: [36]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try std.testing.expectError(error.BufferTooSmall, builder.addARecord("example.com", 3600, .{ 1, 2, 3, 4 }));
}

test "Message.Builder addAAAARecord guards final RDATA copy" {
    // AAAA RDATA 为 16 字节；48 字节缓冲区让守卫写入通过（到 pos=35），
    // 仅 16 字节 RDATA 拷贝越界 (35+16=51 > 48)。
    var buf: [48]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    const ip = @as([16]u8, @splat(0));
    try std.testing.expectError(error.BufferTooSmall, builder.addAAAARecord("example.com", 3600, ip));
}

test "Message.Builder round-trips escaped presentation names (RFC 1035 5.1)" {
    const MessageParser = @import("parser.zig").MessageParser;
    const cases = [_]struct { wire: []const u8, pres: []const u8 }{
        .{ .wire = "\x01.\x00", .pres = "\\." },
        .{ .wire = "\x0bexample.com\x00", .pres = "example\\.com" },
        .{ .wire = "\x01.\x03com\x00", .pres = "\\..com" },
        .{ .wire = "\x05a\\b\x00\xff\x03com\x00", .pres = "a\\\\b\\000\\255.com" },
    };
    for (cases) |c| {
        var msg_in: [64]u8 = @splat(0);
        @memcpy(msg_in[12..][0..c.wire.len], c.wire);
        const p_in = MessageParser.init(msg_in[0 .. 12 + c.wire.len]);
        var str_buf: [256]u8 = undefined;
        const formatted = try p_in.formatNameAt(12, &str_buf);
        try std.testing.expectEqualStrings(c.pres, formatted);

        // 重编码后线格式字节必须与原输入完全一致（无损闭环）
        var out_pkt: [128]u8 = undefined;
        var builder = try Message.Builder.init(&out_pkt);
        try builder.addQuestion(formatted, .A, 1);
        const pkt = builder.finish(.{ .id = 1 });
        try std.testing.expectEqualSlices(u8, c.wire, pkt[12 .. 12 + c.wire.len]);
    }
}

test "Message.parseTcpFrame distinguishes MalformedHeader (<12B) from PacketTooShort" {
    // 声明 msg_len=0 或 msg_len=4 (<12) 的帧永远不可能合法 -> MalformedHeader
    try std.testing.expectError(error.MalformedHeader, Message.parseTcpFrame("\x00\x00"));
    try std.testing.expectError(error.MalformedHeader, Message.parseTcpFrame("\x00\x04abcd"));
    // 仅收到 1 字节长度头，或 msg_len>=12 但载荷未收齐 -> PacketTooShort（继续读套接字）
    try std.testing.expectError(error.PacketTooShort, Message.parseTcpFrame("\x00"));
    try std.testing.expectError(error.PacketTooShort, Message.parseTcpFrame("\x00\x10abcd"));
}

test "Edns and Builder enforce strict OPT section, root owner, and TLV validity" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [512]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 默认处于 .answer 分区：addRecordRaw 写 OPT 须报 InvalidRecordOrder
    try std.testing.expectError(error.InvalidRecordOrder, builder.addRecordRaw("", 41, 1232, 0, ""));
    try builder.setSection(.additional);
    // 非根 owner 写 OPT 须报 MalformedName
    try std.testing.expectError(error.MalformedName, builder.addRecordRaw("example.com", 41, 1232, 0, ""));
    // 畸形 TLV 写 OPT 须报 InvalidRData 且保持原子回滚（opt_added 仍为 false）
    try std.testing.expectError(error.InvalidRData, builder.addOptRecordRaw(1232, 0, "\xff\xff"));
    try builder.addOptRecordRaw(1232, 0, "");

    // Edns.fromOpt 拒绝非 OPT 记录与非单字节根 owner 的 OPT 记录
    const non_opt = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = 1,
        .ttl = 60,
        .rdlength = 0,
        .rdata = "",
        .rdata_offset = 23,
    };
    try std.testing.expectError(error.InvalidType, Edns.fromOpt(non_opt));

    const bad_owner_opt = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 15, // 非单字节根（如 "\x01a\x00"）
        .rtype = .OPT,
        .class = 1232,
        .ttl = 0,
        .rdlength = 0,
        .rdata = "",
        .rdata_offset = 25,
    };
    try std.testing.expectError(error.MalformedName, Edns.fromOpt(bad_owner_opt));

    // NSEC 构造拒绝空位图；CAA 构造拒绝非字母数字 tag
    var b2 = try Message.Builder.init(&buf);
    try std.testing.expectError(error.InvalidRData, b2.addNSECRecord("example.com", 60, "a.example.com", &.{}));
    try std.testing.expectError(error.InvalidRData, b2.addCAARecord("example.com", 60, 0, "issue;", "ca.example.net"));
    _ = MessageParser;
}

test "Message.Builder restores bucket index cleanly after failed add above threshold" {
    const MessageParser = @import("parser.zig").MessageParser;
    var buf: [420]u8 = undefined;
    var builder = try Message.Builder.init(&buf);

    // 写入 10 个不同二级域（>16 个后缀槽，触发 64 桶索引构建）
    var nbuf: [64]u8 = undefined;
    for (0..10) |i| {
        const name = try std.fmt.bufPrint(&nbuf, "h{d}.z{d}.example", .{ i, i });
        try builder.addARecord(name, 60, .{ 10, 0, 0, @intCast(i) });
    }
    try std.testing.expect(builder.compression_count > Message.Builder.BUCKET_THRESHOLD);

    // 构造一条新名字 + 超长 TXT 令其在已写入部分前缀并入桶后触发 BufferTooSmall 回滚
    var big_txt: [200]u8 = @splat('x');
    const snap_pos = builder.pos;
    const snap_count = builder.compression_count;
    try std.testing.expectError(error.BufferTooSmall, builder.addTXTRecord("rollback.newzone.example", 60, &big_txt));
    try std.testing.expectEqual(snap_pos, builder.pos);
    try std.testing.expectEqual(snap_count, builder.compression_count);

    // 回滚后桶索引不得残留悬垂槽位，继续压缩已有名字仍须正常命中并可解析
    const reuse_pos = builder.pos;
    try builder.addARecord("h9.z9.example", 60, .{ 10, 0, 1, 9 });
    try std.testing.expectEqual(@as(usize, 2 + 14), builder.pos - reuse_pos);

    const pkt = builder.finish(.{ .id = 1, .qr = 1 });
    const parser = MessageParser.init(pkt);
    var out: [256]u8 = undefined;
    try std.testing.expectEqualStrings("h9.z9.example", try parser.formatNameAt(reuse_pos, &out));
}

test "Message.Builder setEdns preserves OPT across TC=1 truncation and prevents silent NODATA (RFC 6891 §7)" {
    // 缓冲区 56 字节：Header(12) + Question(17) + 预留裸 OPT(11) = 40，仅够再放 1 条压缩 A 记录(+16 -> 56)
    var buf: [56]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.setSection(.question); // 新建 Builder 允许显式 setSection(.question)
    try builder.addQuestion("example.com", .A, 1);

    // 提前预留 EDNS（含 CO 标志 0x4000 与小载荷 256），不改变当前分区
    var edns_cfg = Edns{ .udp_payload_size = 256, .z_flags = 0x4000 };
    try std.testing.expectEqual(@as(u16, 512), edns_cfg.effectiveUdpPayloadSize());
    try builder.setEdns(edns_cfg);

    // 第一条 A 自动进入 Answer 区，第二条因预留了 11B OPT 空间而触发 BufferTooSmall
    try builder.addARecord("example.com", 60, .{ 192, 0, 2, 1 });
    try std.testing.expectError(error.BufferTooSmall, builder.addARecord("example.com", 60, .{ 192, 0, 2, 2 }));

    var hdr = Header{ .id = 0x42, .qr = 1, .aa = 1, .tc = 1 };
    edns_cfg.setFullRcode(&hdr, .BADCOOKIE);
    try builder.updateEdns(edns_cfg);

    const pkt = builder.finish(hdr);
    try std.testing.expectEqual(@as(usize, 56), pkt.len);

    const parsed = try Message.parse(pkt);
    try std.testing.expectEqual(@as(u1, 1), parsed.header.tc);
    try std.testing.expectEqual(@as(u16, 1), parsed.header.qdcount);
    try std.testing.expectEqual(@as(u16, 1), parsed.header.ancount);
    try std.testing.expectEqual(@as(u16, 1), parsed.header.arcount);

    const decoded_edns = (try parsed.findEdns()).?;
    try std.testing.expectEqual(ExtendedRcode.BADCOOKIE, decoded_edns.fullRcode(parsed.header));
    try std.testing.expectEqual(@as(u15, 0x4000), decoded_edns.z_flags);
    try std.testing.expectEqual(@as(u16, 512), decoded_edns.effectiveUdpPayloadSize());

    // 直接走 addOptRecord 隐式跳到 additional 后若未 setSection(.additional) 继续写 A 记录须报错防静默 NODATA
    var buf2: [128]u8 = undefined;
    var b2 = try Message.Builder.init(&buf2);
    try b2.addQuestion("example.com", .A, 1);
    try b2.addOptRecord(.{});
    try std.testing.expectError(error.InvalidRecordOrder, b2.addARecord("example.com", 60, .{ 1, 2, 3, 4 }));
    // 显式确认处于 .additional 后允许继续添加附加区记录（如 TSIG）
    try b2.setSection(.additional);
    try b2.addARecord("ns1.example.com", 60, .{ 1, 2, 3, 4 });

    // 先切到 .authority 再调 addQuestion 须被拒绝
    var b3 = try Message.Builder.init(&buf2);
    try b3.setSection(.authority);
    try std.testing.expectError(error.InvalidRecordOrder, b3.addQuestion("example.com", .A, 1));

    // addOptRecordRaw 同样触发隐式附加区保护锁，显式 setSection(.additional) 后解锁
    var b4 = try Message.Builder.init(&buf2);
    try b4.addQuestion("example.com", .A, 1);
    try b4.addOptRecordRaw(1232, 0, "");
    try std.testing.expectError(error.InvalidRecordOrder, b4.addARecord("example.com", 60, .{ 1, 2, 3, 4 }));
    try b4.setSection(.additional);
    try b4.addRecordRaw("example.com", @backingInt(Type.TSIG), @backingInt(@import("types.zig").Class.ANY), 0, "\x01\x02");

    // setEdns 配合 initTcp / finishTcp 在 TCP 帧末尾自动落盘 OPT 且可由 parseTcp + findEdns 往返解析
    var tcp_buf: [128]u8 = undefined;
    var tb = try Message.Builder.initTcp(&tcp_buf);
    try tb.addQuestion("example.com", .A, 1);
    try tb.setEdns(.{ .udp_payload_size = 4096, .dnssec_ok = true });
    try tb.addARecord("example.com", 300, .{ 93, 184, 216, 34 });
    const tcp_frame = try tb.finishTcp(.{ .id = 0x99, .qr = 1, .aa = 1 });
    const tcp_msg = try Message.parseTcp(tcp_frame);
    try std.testing.expectEqual(@as(u16, 1), tcp_msg.header.qdcount);
    try std.testing.expectEqual(@as(u16, 1), tcp_msg.header.ancount);
    try std.testing.expectEqual(@as(u16, 1), tcp_msg.header.arcount);
    const tcp_edns = (try tcp_msg.findEdns()).?;
    try std.testing.expectEqual(@as(u16, 4096), tcp_edns.udp_payload_size);
    try std.testing.expect(tcp_edns.dnssec_ok);
}

test "Message.Builder writeNameRaw registers suffixes for subsequent glue compression and rolls back cleanly" {
    // 1. SRV target 自身不压缩（RFC 2782），但紧随其后的附加区胶水 A 记录 owner 压缩为 2 字节指针
    var buf: [256]u8 = undefined;
    var builder = try Message.Builder.init(&buf);
    try builder.addSRVRecord("_sip._tcp.example.com", 300, 10, 20, 5060, "sip1.svc.example.net");
    try builder.setSection(.additional);
    const glue_a_start = builder.pos;
    try builder.addARecord("sip1.svc.example.net", 300, .{ 192, 0, 2, 10 });
    // 胶水 A 记录总长应为 2(压缩指针) + 10(固定头) + 4(IPv4) = 16 字节
    try std.testing.expectEqual(@as(usize, 16), builder.pos - glue_a_start);

    // 2. HTTPS TargetName 自身不压缩（RFC 9460 §2.2），后续胶水 AAAA 记录 owner 同样压缩为 2 字节指针
    var b_https = try Message.Builder.init(&buf);
    try b_https.addHTTPSRecord("example.com", 300, 1, "h3.cdn.example.org", "\x00\x03\x00\x02\x01\xbb");
    try b_https.setSection(.additional);
    const glue_aaaa_start = b_https.pos;
    try b_https.addAAAARecord("h3.cdn.example.org", 300, @splat(1));
    // 2(压缩指针) + 10(固定头) + 16(IPv6) = 28 字节
    try std.testing.expectEqual(@as(usize, 28), b_https.pos - glue_aaaa_start);

    const pkt = b_https.finish(.{ .id = 1, .qr = 1, .aa = 1 });
    const msg = try Message.parse(pkt);
    var secs = msg.sections();
    const ans = (try secs.nextAnswer()).?;
    const https_rd = try secs.parseRData(ans);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("h3.cdn.example.org", try https_rd.HTTPS.target.str(&nbuf));
    const glue = (try secs.nextAdditional()).?;
    try std.testing.expect(try secs.nameEqualsAt(glue.name_pos, "h3.cdn.example.org"));
    try secs.expectEnd();

    // 3. SVCB 写完未压缩 target 并入压缩表后若因 params 超出缓冲区失败，压缩表登记必须随快照一并回滚：
    // Header(12) + owner "a.example"(11) + 固定头(10) + priority(2) + target "ghost.target.invalid"(22) = 57B <= 60B，
    // 确保 writeNameRaw 已完成写入与登记，随后因 20B params (57+20=77 > 60) 触发回滚。
    var tight: [60]u8 = undefined;
    var b_rollback = try Message.Builder.init(&tight);
    const big_params = "\x00\x04\x00\x10" ++ "\xc0\x00\x02\x01\xc0\x00\x02\x02\xc0\x00\x02\x03\xc0\x00\x02\x04";
    try std.testing.expectError(
        error.BufferTooSmall,
        b_rollback.addSVCBRecord("a.example", 60, 1, "ghost.target.invalid", big_params),
    );
    try std.testing.expectEqual(@as(u8, 0), b_rollback.compression_count);
    // 后续写入同名记录不得指向刚才已回滚废弃的字节，owner 必须完整展开为 22 字节而非 2 字节指针
    try b_rollback.addARecord("ghost.target.invalid", 60, .{ 1, 1, 1, 1 });
    const rb_pkt = b_rollback.finish(.{ .id = 2, .qr = 1 });
    var rb_parser = Parser.init(rb_pkt);
    const rb_rr = (try rb_parser.nextRR()).?;
    try std.testing.expectEqual(@as(usize, 22), rb_rr.name_end_pos - rb_rr.name_pos);
    try std.testing.expectEqualStrings("ghost.target.invalid", try rb_parser.formatNameAt(rb_rr.name_pos, &nbuf));
}

test "Message.findEdns and SectionParser handle QDCOUNT=0 Cookie probes, misplaced OPT, and trailing bytes" {
    // 1. RFC 7873 §5.4: QDCOUNT=0, ARCOUNT=1 的纯 Cookie 探测包
    var probe_buf: [64]u8 = undefined;
    var pb = try Message.Builder.init(&probe_buf);
    try pb.addOptRecord(.{
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "" },
        .extra_options = "\x00\x0f\x00\x02\x00\x12", // 附带 EDE(15)
    });
    const probe_pkt = pb.finish(.{ .id = 7 });
    const probe_msg = try Message.parse(probe_pkt);
    try std.testing.expectEqual(@as(u16, 0), probe_msg.header.qdcount);

    var secs = probe_msg.sections();
    try std.testing.expect((try secs.nextQuestion()) == null); // 绝不误把 OPT 当 Question
    const opt_rr = (try secs.nextAdditional()).?;
    try std.testing.expectEqual(Type.OPT, opt_rr.rtype);
    try secs.expectEnd();

    const probe_edns = (try probe_msg.findEdns()).?;
    var opt_it = probe_edns.optionsIterator();
    try std.testing.expectEqual(OptionCode.COOKIE, (try opt_it.next()).?.code);
    try std.testing.expectEqual(OptionCode.EDE, (try opt_it.next()).?.code);
    try std.testing.expect((try opt_it.next()) == null);

    // 2. 报文末尾夹带多余字节 -> Message.findEdns 报 TrailingBytes
    var with_trail: [64]u8 = @splat(0);
    @memcpy(with_trail[0..probe_pkt.len], probe_pkt);
    const trail_msg = try Message.parse(with_trail[0 .. probe_pkt.len + 2]);
    try std.testing.expectError(error.TrailingBytes, trail_msg.findEdns());

    // 3. OPT 混入 Answer 区 -> Message.findEdns 与 SectionParser 均报 MisplacedOptRecord
    var bad_ans: [32]u8 = @splat(0);
    bad_ans[7] = 1; // ANCOUNT = 1
    bad_ans[12] = 0; // root
    mem.writeInt(u16, bad_ans[13..15], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, bad_ans[15..17], 1232, .big);
    const bad_msg = try Message.parse(bad_ans[0..23]);
    try std.testing.expectError(error.MisplacedOptRecord, bad_msg.findEdns());
    var bad_secs = bad_msg.sections();
    try std.testing.expectError(error.MisplacedOptRecord, bad_secs.nextAnswer());
}

test "SectionParser caches single-pass edns() and supports skip* helpers; consumeEdns advances cursor" {
    var buf: [256]u8 = undefined;
    var b = try Message.Builder.init(&buf);
    try b.addQuestion("example.com", .A, 1);
    try b.addARecord("example.com", 60, .{ 93, 184, 216, 34 });
    try b.setSection(.authority);
    try b.addNSRecord("example.com", 300, "ns1.example.com");
    try b.setEdns(.{
        .udp_payload_size = 1400,
        .dnssec_ok = true,
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "" },
    });
    const pkt = b.finish(.{ .id = 11, .qr = 1, .aa = 1 });

    // 1. SectionParser 单趟跳过中间分区并通过 edns() 直接拿到缓存的完整 Edns
    const msg = try Message.parse(pkt);
    var secs = msg.sections();
    _ = (try secs.nextQuestion()).?;
    try secs.skipAnswers();
    try secs.skipAuthorities();
    try secs.skipAdditionals();
    try secs.expectEnd();
    const cached = secs.edns().?;
    try std.testing.expectEqual(@as(u16, 1400), cached.udp_payload_size);
    try std.testing.expect(cached.dnssec_ok);
    try std.testing.expect(cached.cookie != null);

    // 2. MessageParser.consumeEdns 一次解出 params 并推进游标至末尾供 expectEnd 直接校验
    var mp = Parser.init(pkt);
    try mp.skipQuestions(msg.header.qdcount);
    try mp.skipNonAdditionalRecords(@as(usize, msg.header.ancount) + msg.header.nscount);
    const consumed = (try mp.consumeEdns(msg.header.arcount)).?;
    try std.testing.expectEqual(@as(u16, 1400), consumed.params.udp_payload_size);
    try std.testing.expect(consumed.params.dnssec_ok);
    try mp.expectEnd();
}

test "Builder rejects duplicate/malformed COOKIE on encode, supports withPreservedOptions, TSIG ordering, and TCP/Raw finish" {
    var buf: [512]u8 = undefined;
    const valid_cookie = @import("types.zig").CookieData{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "" };
    const valid_cookie_tlv = "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    const bad_cookie_tlv = "\x00\x0a\x00\x03\xff\xff\xff";

    // 1. 构造侧严禁重复 COOKIE 或夹带畸形次条 COOKIE
    var b1 = try Message.Builder.init(&buf);
    try std.testing.expectError(error.MalformedCookie, b1.addOptRecord(.{
        .cookie = valid_cookie,
        .extra_options = valid_cookie_tlv,
    }));
    try std.testing.expectError(error.MalformedCookie, b1.addOptRecordRaw(1232, 0, valid_cookie_tlv ++ bad_cookie_tlv));
    try b1.setSection(.additional);
    try std.testing.expectError(error.MalformedCookie, b1.addRecordRaw("", @backingInt(Type.OPT), 1232, 0, valid_cookie_tlv ++ bad_cookie_tlv));

    // 2. withPreservedOptions 过滤 ECS/COOKIE 并无损保留 NSID/EDE 等其余 TLV
    var b_in = try Message.Builder.init(&buf);
    try b_in.addOptRecord(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0, 2 } },
        .cookie = valid_cookie,
        .extra_options = "\x00\x03\x00\x03ns1\x00\x0f\x00\x02\x00\x12",
    });
    const in_pkt = b_in.finish(.{ .id = 1 });
    const parsed_edns = (try (try Message.parse(in_pkt)).findEdns()).?;

    var extra_buf: [64]u8 = undefined;
    var forwarded = try parsed_edns.withPreservedOptions(&extra_buf);
    forwarded.cookie = .{ .client = valid_cookie.client, .server = "\xaa\xbb\xcc\xdd\xee\xff\x11\x22" };

    var out_buf: [512]u8 = undefined;
    var b_out = try Message.Builder.init(&out_buf);
    try b_out.setEdns(forwarded);
    const out_pkt = b_out.finish(.{ .id = 1, .qr = 1 });
    const re_edns = (try (try Message.parse(out_pkt)).findEdns()).?;
    try std.testing.expectEqual(@as(usize, 8), re_edns.cookie.?.server.len);
    var it = re_edns.optionsIterator();
    try std.testing.expectEqual(OptionCode.ECS, (try it.next()).?.code);
    try std.testing.expectEqual(OptionCode.COOKIE, (try it.next()).?.code);
    try std.testing.expectEqual(OptionCode.NSID, (try it.next()).?.code);
    try std.testing.expectEqual(OptionCode.EDE, (try it.next()).?.code);
    try std.testing.expect((try it.next()) == null);

    // 3. setEdns 配合尾置 TSIG（RFC 8945 §5.1）：保证顺序为 [OPT, TSIG]，且 TSIG 后禁止追加记录；若 TSIG 失败则原子回滚预留 OPT
    var tight_tsig: [48]u8 = undefined;
    var b_tsig_rb = try Message.Builder.init(&tight_tsig);
    try b_tsig_rb.addQuestion("example.com", .A, 1); // pos = 29
    try b_tsig_rb.setEdns(.{ .udp_payload_size = 1232 }); // 预留 11B -> 剩余 8B
    try b_tsig_rb.setSection(.additional);
    try std.testing.expectError(
        error.BufferTooSmall,
        b_tsig_rb.addRecordRaw("key.example", @backingInt(Type.TSIG), @backingInt(@import("types.zig").Class.ANY), 0, "\x00\x01\x02\x03"),
    );
    // 失败后预留 OPT 与 pos 必须完整回滚，仍可置 TC=1 发出带 OPT 的截断响应
    const rb_pkt = b_tsig_rb.finish(.{ .id = 9, .qr = 1, .tc = 1 });
    const rb_msg = try Message.parse(rb_pkt);
    try std.testing.expectEqual(@as(u16, 1), rb_msg.header.arcount);
    try std.testing.expect((try rb_msg.findEdns()) != null);

    var b_tsig = try Message.Builder.init(&buf);
    try b_tsig.addQuestion("example.com", .A, 1);
    try b_tsig.setEdns(.{ .udp_payload_size = 1232 });
    try b_tsig.setSection(.additional);
    try b_tsig.addRecordRaw("key.example", @backingInt(Type.TSIG), @backingInt(@import("types.zig").Class.ANY), 0, "\x00\x00");
    // TSIG 之后禁止再追加任何记录
    try std.testing.expectError(error.InvalidRecordOrder, b_tsig.addARecord("example.com", 60, .{ 1, 2, 3, 4 }));
    const tsig_pkt = b_tsig.finish(.{ .id = 10, .qr = 1 });
    var tsig_secs = (try Message.parse(tsig_pkt)).sections();
    _ = (try tsig_secs.nextQuestion()).?;
    try std.testing.expectEqual(Type.OPT, (try tsig_secs.nextAdditional()).?.rtype);
    try std.testing.expectEqual(Type.TSIG, (try tsig_secs.nextAdditional()).?.rtype);
    try tsig_secs.expectEnd();

    // 4. initTcp + finish 自动回填 2B 长度头；setEdns + finishRaw 自动同步 arcount
    var tcp_buf: [128]u8 = @splat(0xAA);
    var b_tcp = try Message.Builder.initTcp(&tcp_buf);
    try b_tcp.addQuestion("example.com", .A, 1);
    const tcp_frame = b_tcp.finish(.{ .id = 0x55 });
    const parsed_tcp = try Message.parseTcp(tcp_frame);
    try std.testing.expectEqual(@as(u16, 0x55), parsed_tcp.header.id);

    var b_raw = try Message.Builder.init(&buf);
    try b_raw.setEdns(.{ .udp_payload_size = 1232 });
    const raw_pkt = b_raw.finishRaw(.{ .id = 0x66 });
    try std.testing.expect((try (try Message.parse(raw_pkt)).findEdns()) != null);
}

test "Builder supports CDS/CDNSKEY/DNAME/HINFO/SSHFP/TLSA, escaped-name compression, addQuestionFrom, and reset" {
    var buf: [1024]u8 = undefined;
    var b = try Message.Builder.init(&buf);
    try std.testing.expect(@sizeOf(Message.Builder) <= 1280);

    // 1. 含 `\032` 与 `\.` 的 DNS-SD 实例名参与整名及公共后缀压缩
    const dnssd = "My\\032Server\\.1._http._tcp.local";
    try b.addQuestion(dnssd, .SRV, 1);
    const p1 = b.pos;
    try b.addTXTRecord(dnssd, 120, "txtvers=1");
    // owner 压缩为 2 字节指针：2 + 10(固定头) + 10(TXT) = 22 字节
    try std.testing.expectEqual(@as(usize, 22), b.pos - p1);
    const p2 = b.pos;
    try b.addARecord("host._http._tcp.local", 120, .{ 192, 0, 2, 9 });
    // 共享后缀 "_http._tcp.local" 压缩为 2 字节指针："host"(5) + 2 + 10 + 4 = 21 字节
    try std.testing.expectEqual(@as(usize, 21), b.pos - p2);

    const dnssd_pkt = b.finish(.{ .id = 1, .qr = 1, .aa = 1 });
    const dnssd_msg = try Message.parse(dnssd_pkt);
    var dnssd_secs = dnssd_msg.sections();
    const q = (try dnssd_secs.nextQuestion()).?;
    try std.testing.expect(try dnssd_secs.nameEqualsAt(q.name_pos, dnssd));
    const txt_rr = (try dnssd_secs.nextAnswer()).?;
    try std.testing.expect(try dnssd_secs.nameEqualsAt(txt_rr.name_pos, dnssd));
    const a_rr = (try dnssd_secs.nextAnswer()).?;
    try std.testing.expect(try dnssd_secs.nameEqualsAt(a_rr.name_pos, "host._http._tcp.local"));
    try dnssd_secs.expectEnd();

    // 2. reset 复用 Builder + addQuestionFrom 零转义回显 Question + 新增 6 种记录往返
    var resp_buf: [1024]u8 = undefined;
    try b.reset(&resp_buf);
    try b.addQuestionFrom(dnssd_pkt, q);
    try b.addDNAMERecord("alias.example.com", 300, "target.example.com");
    try b.addHINFORecord("example.com", 60, "RFC8482", "");
    try b.addSSHFPRecord("example.com", 300, 4, 2, "\xaa\xbb\xcc\xdd");
    try b.addTLSARecord("_443._tcp.example.com", 300, 3, 1, 1, "\x11\x22\x33\x44");
    try b.addCDSRecord("example.com", 3600, 0x3039, 8, 2, "\xde\xad\xbe\xef");
    try b.addCDNSKEYRecord("example.com", 3600, 257, 3, 8, "PUBKEY");

    const all_pkt = b.finish(.{ .id = 2, .qr = 1, .aa = 1 });
    var secs = (try Message.parse(all_pkt)).sections();
    const echoed_q = (try secs.nextQuestion()).?;
    try std.testing.expect(try secs.nameEqualsAt(echoed_q.name_pos, dnssd));

    var nbuf: [256]u8 = undefined;
    const r_dname = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqualStrings("target.example.com", try r_dname.DNAME.str(&nbuf));
    const r_hinfo = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqualStrings("RFC8482", r_hinfo.HINFO.cpu);
    const r_sshfp = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u8, 4), r_sshfp.SSHFP.algorithm);
    const r_tlsa = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u8, 3), r_tlsa.TLSA.usage);
    const r_cds = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u16, 0x3039), r_cds.CDS.key_tag);
    const r_cdnskey = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqualStrings("PUBKEY", r_cdnskey.CDNSKEY.public_key);
    try secs.expectEnd();
}

test "Edns.preservingOptions forwards non-ECS/COOKIE TLVs zero-copy without duplication" {
    var qbuf: [256]u8 = undefined;
    var qb = try Message.Builder.init(&qbuf);
    try qb.addQuestion("example.com", .A, 1);
    try qb.setEdns(.{
        .udp_payload_size = 1232,
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 198, 51, 100 } },
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = &.{} },
        .extra_options = "\x00\x03\x00\x04ns01\x00\x0c\x00\x02\x00\x00", // NSID + Padding
    });
    const qpkt = qb.finish(.{ .id = 0x77 });
    const parsed_edns = (try (try Message.parse(qpkt)).findEdns()).?;

    var fbuf: [256]u8 = undefined;
    var fb = try Message.Builder.init(&fbuf);
    try fb.addQuestion("example.com", .A, 1);
    var fwd = parsed_edns.preservingOptions();
    fwd.ecs.?.scope_prefix = 24;
    fwd.cookie = .{ .client = parsed_edns.cookie.?.client, .server = "SRVCOOK!" };
    try fb.setEdns(fwd);
    const fpkt = fb.finish(.{ .id = 0x77, .qr = 1 });

    const out_edns = (try (try Message.parse(fpkt)).findEdns()).?;
    try std.testing.expectEqual(@as(u8, 24), out_edns.ecs.?.scope_prefix);
    try std.testing.expectEqualStrings("SRVCOOK!", out_edns.cookie.?.server);
    var it = out_edns.optionsIterator();
    try std.testing.expectEqual(OptionCode.ECS, (try it.next()).?.code);
    try std.testing.expectEqual(OptionCode.COOKIE, (try it.next()).?.code);
    const nsid = (try it.next()).?;
    try std.testing.expectEqual(OptionCode.NSID, nsid.code);
    try std.testing.expectEqualStrings("ns01", nsid.data);
    const pad = (try it.next()).?;
    try std.testing.expectEqual(OptionCode.PADDING, pad.code);
    try std.testing.expectEqual(@as(usize, 2), pad.data.len);
    try std.testing.expect((try it.next()) == null);
}

test "setEdns freezes preservingOptions at call time (safe against request buffer reuse and TSIG rollback)" {
    // 1. 构造带 ECS + COOKIE + NSID 的请求报文并解析 Edns
    var qbuf: [256]u8 = undefined;
    var qb = try Message.Builder.init(&qbuf);
    try qb.addQuestion("example.com", .A, 1);
    try qb.setEdns(.{
        .udp_payload_size = 1232,
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 198, 51, 100 } },
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = &.{} },
        .extra_options = "\x00\x03\x00\x04ns99",
    });
    const qpkt = qb.finish(.{ .id = 0x88 });
    const parsed_edns = (try (try Message.parse(qpkt)).findEdns()).?;

    // 2. 用紧凑缓冲构造响应：setEdns 后立即将原请求缓冲 qbuf 全量覆写为畸形字节 0xFF
    var rbuf: [96]u8 = undefined;
    var rb = try Message.Builder.init(&rbuf);
    try rb.addQuestion("example.com", .A, 1);
    var fwd = parsed_edns.preservingOptions();
    fwd.ecs.?.scope_prefix = 24;
    try rb.setEdns(fwd);

    // 模拟单收包缓冲被下一条请求覆写（若延迟在 finish/flushEdns 遍历 options_raw 将触发错误或崩溃）
    @memset(&qbuf, 0xFF);

    // 若在覆写之后才调用 setEdns，应优雅返回 error.InvalidRData（绝不触发 unreachable）
    var bad_buf: [128]u8 = undefined;
    var bad_b = try Message.Builder.init(&bad_buf);
    try std.testing.expectError(error.InvalidRData, bad_b.setEdns(fwd));

    // 3. 测试附加区写入超大 TSIG 触发临时 flushEdns + BufferTooSmall 回滚（含尾部重叠区恢复）
    try rb.setSection(.additional);
    const huge_tsig: [48]u8 = @splat(0xAA);
    try std.testing.expectError(
        error.BufferTooSmall,
        rb.addRecordRaw("tsig-key.example.com", @backingInt(Type.TSIG), 255, 0, &huge_tsig),
    );

    // 回滚后直接 finish，已冻结的 OPT（含 NSID="ns99"）仍完整无损
    const rpkt = rb.finish(.{ .id = 0x88, .qr = 1 });
    const out_edns = (try (try Message.parse(rpkt)).findEdns()).?;
    try std.testing.expectEqual(@as(u8, 24), out_edns.ecs.?.scope_prefix);
    var it = out_edns.optionsIterator();
    try std.testing.expectEqual(OptionCode.ECS, (try it.next()).?.code);
    try std.testing.expectEqual(OptionCode.COOKIE, (try it.next()).?.code);
    const nsid = (try it.next()).?;
    try std.testing.expectEqual(OptionCode.NSID, nsid.code);
    try std.testing.expectEqualStrings("ns99", nsid.data);
    try std.testing.expect((try it.next()) == null);
}

test "withPreservedOptions retains pre-existing extra_options and flushFirstUnindexed bounds-checks corrupted bytes" {
    // 1. 先向 extra_options 写入 EDE，再调 withPreservedOptions 合并原包 NSID，两侧 TLV 均保留
    var qbuf: [256]u8 = undefined;
    var qb = try Message.Builder.init(&qbuf);
    try qb.addQuestion("example.com", .A, 1);
    try qb.setEdns(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0, 2 } },
        .extra_options = "\x00\x03\x00\x02n1",
    });
    const qpkt = qb.finish(.{ .id = 1 });
    var edns = (try (try Message.parse(qpkt)).findEdns()).?;
    edns.extra_options = "\x00\x0f\x00\x02\x00\x17"; // EDE: Network Error

    var obuf: [64]u8 = undefined;
    const merged = try edns.withPreservedOptions(&obuf);
    try std.testing.expectEqualStrings("\x00\x03\x00\x02n1\x00\x0f\x00\x02\x00\x17", merged.extra_options);

    // 2. flushFirstUnindexed 面对异常无根终止/超界长度字节时安全退化，不越界
    var bbuf: [128]u8 = @splat(0x3F); // 全 63，无 0x00 根结束符
    var b = try Message.Builder.init(&bbuf);
    try b.addQuestion("example.com", .A, 1);
    // 人为破坏已写首名的长度字节使其跨过 b.pos，验证第二次写名触发 flushFirstUnindexed 安全返回
    b.buf[12] = 63;
    try b.addARecord("www.example.com", 60, .{ 1, 2, 3, 4 });
}

test "Edns.withPreservedOptions detaches ECS address and Server Cookie into out_buf (#25)" {
    // 1. 含 ECS + Server Cookie + NSID TLV：拷贝后全部切片均落入 out_buf，覆写原请求缓冲再重编码无损
    var buf: [512]u8 = undefined;
    var b = try Message.Builder.init(&buf);
    try b.addQuestion("example.com", .A, 1);
    const server = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 2 };
    try b.setEdns(.{
        .udp_payload_size = 1232,
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 192, 0, 2 } },
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = &server },
        .extra_options = "\x00\x03\x00\x04nsid",
    });
    const pkt = b.finish(.{ .id = 1 });
    const edns = (try (try Message.parse(pkt)).findEdns()).?;

    var out: [128]u8 = undefined;
    const out_start = @intFromPtr(&out);
    const out_end = out_start + out.len;
    const detached = try edns.withPreservedOptions(&out);

    try std.testing.expect(std.mem.indexOf(u8, &out, "nsid") != null);
    const ecs_ptr = @intFromPtr(detached.ecs.?.address.ptr);
    const srv_ptr = @intFromPtr(detached.cookie.?.server.ptr);
    try std.testing.expect(ecs_ptr >= out_start and ecs_ptr + detached.ecs.?.address.len <= out_end);
    try std.testing.expect(srv_ptr >= out_start and srv_ptr + detached.cookie.?.server.len <= out_end);
    try std.testing.expect(edns.ecs.?.address.ptr != detached.ecs.?.address.ptr);
    try std.testing.expect(edns.cookie.?.server.ptr != detached.cookie.?.server.ptr);

    // 复用/覆写原请求缓冲后再重编码，ECS、Server Cookie 与 NSID 均保持原值
    @memset(&buf, 0xFF);
    var b2 = try Message.Builder.init(&buf);
    try b2.addQuestion("example.com", .A, 1);
    try b2.setEdns(detached);
    const pkt2 = b2.finish(.{ .id = 1, .qr = 1 });
    const re_edns = (try (try Message.parse(pkt2)).findEdns()).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2 }, re_edns.ecs.?.address);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &re_edns.cookie.?.client);
    try std.testing.expectEqualSlices(u8, &server, re_edns.cookie.?.server);
    var opt_it = re_edns.optionsIterator();
    try std.testing.expectEqual(OptionCode.ECS, (try opt_it.next()).?.code);
    try std.testing.expectEqual(OptionCode.COOKIE, (try opt_it.next()).?.code);
    const nsid_opt = (try opt_it.next()).?;
    try std.testing.expectEqual(OptionCode.NSID, nsid_opt.code);
    try std.testing.expectEqualStrings("nsid", nsid_opt.data);
    try std.testing.expect((try opt_it.next()) == null);

    // 幂等性：对已脱离的副本再次传入同一 out_buf 不破坏内容
    const detached_again = try detached.withPreservedOptions(&out);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2 }, detached_again.ecs.?.address);
    try std.testing.expectEqualSlices(u8, &server, detached_again.cookie.?.server);
    try std.testing.expectEqualStrings("\x00\x03\x00\x04nsid", detached_again.extra_options);

    // 2. 仅有 ECS + COOKIE、没有其它 TLV 时也必须脱离原缓冲
    var buf_only: [256]u8 = undefined;
    var b_only = try Message.Builder.init(&buf_only);
    try b_only.setEdns(.{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 198, 51, 100 } },
        .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = &server },
    });
    const pkt_only = b_only.finish(.{ .id = 2 });
    const edns_only = (try (try Message.parse(pkt_only)).findEdns()).?;

    // 缓冲装不下 ECS 地址或 Server Cookie 时均返回 BufferTooSmall
    var small_for_ecs: [2]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, edns_only.withPreservedOptions(&small_for_ecs));
    var small_for_cookie: [10]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, edns_only.withPreservedOptions(&small_for_cookie));

    // 精确装下：3B ECS + 8B Server Cookie = 11B
    var exact_buf: [11]u8 = undefined;
    const det_only = try edns_only.withPreservedOptions(&exact_buf);
    @memset(&buf_only, 0xAA);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 198, 51, 100 }, det_only.ecs.?.address);
    try std.testing.expectEqualSlices(u8, &server, det_only.cookie.?.server);
    try std.testing.expectEqual(@as(usize, 0), det_only.extra_options.len);

    // 3. 手工构造（options_raw 与 extra_options 均为空）+ 客户端单向 Cookie（server.len == 0）精确适配
    var tmp_addr = [_]u8{ 10, 20, 30 };
    const manual = Edns{
        .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &tmp_addr },
        .cookie = .{ .client = .{ 8, 7, 6, 5, 4, 3, 2, 1 }, .server = "" },
    };
    var exact_ecs_only: [3]u8 = undefined;
    const det_manual = try manual.withPreservedOptions(&exact_ecs_only);
    @memset(&tmp_addr, 0);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 10, 20, 30 }, det_manual.ecs.?.address);
    try std.testing.expectEqual(@as(usize, 0), det_manual.cookie.?.server.len);
}

test "Builder enforces SVCB/HTTPS AliasMode and DNSKEY/CDNSKEY protocol=3 (#26, #28)" {
    var buf: [512]u8 = undefined;
    var b = try Message.Builder.init(&buf);

    // 1. AliasMode 拒绝任何非空 SvcParams（含合法与畸形参数），同时按 RFC 9460 §2.5.1 允许根目标 "." / ""
    try std.testing.expectError(error.InvalidRData, b.addHTTPSRecord("example.com", 60, 0, "alias.example", "\x00\x03\x00\x02\x01\xbb"));
    try std.testing.expectError(error.InvalidRData, b.addSVCBRecord("example.com", 60, 0, "alias.example", "\x00\x02\x00\x00\x00\x01\x00\x00"));
    try std.testing.expectError(error.InvalidRData, b.addHTTPSRecord("example.com", 60, 0, ".", "\x00\x03\x00\x02\x01\xbb"));
    try std.testing.expectEqual(@as(usize, 12), b.pos); // 失败不污染状态

    // AliasMode 根目标 "." / ""（表示服务不可用，RFC 9460 §2.5.1）、非根目标与转义点标签 "\." 均合法
    try b.addHTTPSRecord("example.com", 60, 0, ".", "");
    try b.addSVCBRecord("example.com", 60, 0, "", "");
    try b.addHTTPSRecord("example.com", 60, 0, "alias.example", "");
    try b.addSVCBRecord("example.com", 60, 0, "\\.", "");
    // ServiceMode 允许根目标 "." 与合法 SvcParams
    try b.addHTTPSRecord("example.com", 60, 1, ".", "\x00\x03\x00\x02\x01\xbb");

    // 2. DNSKEY / CDNSKEY 拒绝 protocol != 3；protocol == 3（含空公钥）正常构造；addRecordRaw 保持不透明透传
    try std.testing.expectError(error.InvalidRData, b.addDNSKEYRecord("example.com", 60, 256, 1, 8, "ABCD"));
    try std.testing.expectError(error.InvalidRData, b.addCDNSKEYRecord("example.com", 60, 257, 0, 8, "ABCD"));
    try b.addDNSKEYRecord("example.com", 60, 256, 3, 8, "");
    try b.addCDNSKEYRecord("example.com", 60, 257, 3, 8, "ABCD");
    try b.addRecordRaw("raw.example.com", @backingInt(Type.DNSKEY), 1, 60, "\x01\x00\x01\x08ABCD");

    const pkt = b.finish(.{ .id = 1, .qr = 1, .aa = 1 });
    var secs = (try Message.parse(pkt)).sections();
    var nbuf: [256]u8 = undefined;

    const rd_root_https = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u16, 0), rd_root_https.HTTPS.priority);
    try std.testing.expectEqualStrings(".", try rd_root_https.HTTPS.target.str(&nbuf));
    try std.testing.expectEqual(@as(usize, 0), rd_root_https.HTTPS.params.len);

    const rd_root_svcb = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u16, 0), rd_root_svcb.SVCB.priority);
    try std.testing.expectEqualStrings(".", try rd_root_svcb.SVCB.target.str(&nbuf));
    try std.testing.expectEqual(@as(usize, 0), rd_root_svcb.SVCB.params.len);

    const rd_alias = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u16, 0), rd_alias.HTTPS.priority);
    try std.testing.expectEqualStrings("alias.example", try rd_alias.HTTPS.target.str(&nbuf));
    try std.testing.expectEqual(@as(usize, 0), rd_alias.HTTPS.params.len);

    const rd_dot_lbl = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqualStrings("\\.", try rd_dot_lbl.SVCB.target.str(&nbuf));

    const rd_svc = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u16, 1), rd_svc.HTTPS.priority);
    try std.testing.expectEqualStrings(".", try rd_svc.HTTPS.target.str(&nbuf));

    const rd_dk = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u8, 3), rd_dk.DNSKEY.protocol);
    try std.testing.expectEqual(@as(usize, 0), rd_dk.DNSKEY.public_key.len);

    const rd_cdk = try secs.parseRData((try secs.nextAnswer()).?);
    try std.testing.expectEqual(@as(u8, 3), rd_cdk.CDNSKEY.protocol);

    // 透传写入的 protocol=1 原始 DNSKEY 在解析端被拒
    const raw_dk_rr = (try secs.nextAnswer()).?;
    try std.testing.expectError(error.InvalidRData, secs.parseRData(raw_dk_rr));
    try secs.expectEnd();

    // 3. 超 65535 字节 RDATA 在 TXT / RRSIG 上与 CAA / DNSKEY 一致返回 MessageTooLong
    const huge = try std.testing.allocator.alloc(u8, 65536);
    defer std.testing.allocator.free(huge);
    @memset(huge, 'a');
    var b_len = try Message.Builder.init(&buf);
    try std.testing.expectError(error.MessageTooLong, b_len.addTXTRecord("example.com", 60, huge));
    try std.testing.expectError(error.MessageTooLong, b_len.addRRSIGRecord("example.com", 60, .{
        .type_covered = 1,
        .algorithm = 8,
        .labels = 2,
        .original_ttl = 60,
        .expiration = 1,
        .inception = 0,
        .key_tag = 1,
        .signer = "example.com",
        .signature = huge,
    }));
}

test "SectionParser rolls back pos and remaining counts on OPT / section failures (#27)" {
    // 1. Additional OPT TLV 畸形：nextAdditional 与 skipAdditionals 均不消费记录，pos/ar_rem 保持不变
    var pkt: [32]u8 = @splat(0);
    mem.writeInt(u16, pkt[10..12], 1, .big); // AR=1
    pkt[12] = 0; // root
    mem.writeInt(u16, pkt[13..15], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, pkt[15..17], 1232, .big);
    mem.writeInt(u16, pkt[21..23], 3, .big); // rdlength=3，但总长只有 24 字节或 TLV 头不足 4 字节

    const msg = try Message.parse(pkt[0..26]);
    var secs = msg.sections();
    const pos_before = secs.parser.pos;
    try std.testing.expectError(error.InvalidRData, secs.nextAdditional());
    try std.testing.expectEqual(pos_before, secs.parser.pos);
    try std.testing.expectEqual(@as(u16, 1), secs.ar_rem);
    try std.testing.expect(secs.edns() == null);
    // 可继续用同一 SectionParser 复现原始错误
    try std.testing.expectError(error.InvalidRData, secs.skipAdditionals());
    try std.testing.expectEqual(pos_before, secs.parser.pos);
    try std.testing.expectEqual(@as(u16, 1), secs.ar_rem);

    // 2. Additional 非根 OPT owner 失败同样回滚
    var bad_owner: [32]u8 = @splat(0);
    mem.writeInt(u16, bad_owner[10..12], 1, .big);
    bad_owner[12] = 1;
    bad_owner[13] = 'a';
    bad_owner[14] = 0;
    mem.writeInt(u16, bad_owner[15..17], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, bad_owner[17..19], 1232, .big);
    var secs_owner = (try Message.parse(bad_owner[0..25])).sections();
    try std.testing.expectError(error.MalformedName, secs_owner.nextAdditional());
    try std.testing.expectEqual(@as(usize, 12), secs_owner.parser.pos);
    try std.testing.expectEqual(@as(u16, 1), secs_owner.ar_rem);

    // 3. Additional 含 2 条 OPT：第 1 条合法、第 2 条触发 MultipleOptRecords -> skipAdditionals 完整回滚 pos/ar_rem/opt_edns
    var dup_opt: [48]u8 = @splat(0);
    mem.writeInt(u16, dup_opt[10..12], 2, .big); // AR=2
    var p: usize = 12;
    inline for (.{ 1232, 4096 }) |sz| {
        dup_opt[p] = 0;
        p += 1;
        mem.writeInt(u16, dup_opt[p..][0..2], @backingInt(Type.OPT), .big);
        mem.writeInt(u16, dup_opt[p + 2 ..][0..2], sz, .big);
        p += 10;
    }
    var secs_dup = (try Message.parse(dup_opt[0..p])).sections();
    try std.testing.expectError(error.MultipleOptRecords, secs_dup.skipAdditionals());
    try std.testing.expectEqual(@as(usize, 12), secs_dup.parser.pos);
    try std.testing.expectEqual(@as(u16, 2), secs_dup.ar_rem);
    try std.testing.expect(secs_dup.edns() == null);
    // 逐条读：第 1 条成功，第 2 条失败且回滚到第 2 条起点（ar_rem 留 1，不会把下一条算丢）
    _ = (try secs_dup.nextAdditional()).?;
    const pos_second = secs_dup.parser.pos;
    try std.testing.expectError(error.MultipleOptRecords, secs_dup.nextAdditional());
    try std.testing.expectEqual(pos_second, secs_dup.parser.pos);
    try std.testing.expectEqual(@as(u16, 1), secs_dup.ar_rem);
    try std.testing.expectError(error.MultipleOptRecords, secs_dup.nextAdditional());

    // 4. Answer 与 Authority 区：第 1 条正常 A、第 2 条错放 OPT -> skip* 与 next* 均不出现 pos/计数分叉
    inline for (.{ Section.answer, Section.authority }) |sec| {
        var mis: [64]u8 = @splat(0);
        if (sec == .answer) {
            mem.writeInt(u16, mis[6..8], 2, .big); // AN=2
        } else {
            mem.writeInt(u16, mis[8..10], 2, .big); // NS=2
        }
        var mp: usize = 12;
        // 第 1 条合法 A
        mis[mp] = 0;
        mp += 1;
        mem.writeInt(u16, mis[mp..][0..2], @backingInt(Type.A), .big);
        mem.writeInt(u16, mis[mp + 2 ..][0..2], 1, .big);
        mem.writeInt(u16, mis[mp + 8 ..][0..2], 4, .big);
        mp += 14;
        // 第 2 条错放 OPT
        mis[mp] = 0;
        mp += 1;
        mem.writeInt(u16, mis[mp..][0..2], @backingInt(Type.OPT), .big);
        mem.writeInt(u16, mis[mp + 2 ..][0..2], 1232, .big);
        mp += 10;

        var sp = (try Message.parse(mis[0..mp])).sections();
        if (sec == .answer) {
            try std.testing.expectError(error.MisplacedOptRecord, sp.skipAnswers());
            try std.testing.expectEqual(@as(usize, 12), sp.parser.pos);
            try std.testing.expectEqual(@as(u16, 2), sp.an_rem);
            _ = (try sp.nextAnswer()).?;
            const pos2 = sp.parser.pos;
            try std.testing.expectError(error.MisplacedOptRecord, sp.nextAnswer());
            try std.testing.expectEqual(pos2, sp.parser.pos);
            try std.testing.expectEqual(@as(u16, 1), sp.an_rem);
            try std.testing.expectError(error.MisplacedOptRecord, sp.nextAnswer());
        } else {
            try std.testing.expectError(error.MisplacedOptRecord, sp.skipAuthorities());
            try std.testing.expectEqual(@as(usize, 12), sp.parser.pos);
            try std.testing.expectEqual(@as(u16, 2), sp.ns_rem);
            _ = (try sp.nextAuthority()).?;
            const pos2 = sp.parser.pos;
            try std.testing.expectError(error.MisplacedOptRecord, sp.nextAuthority());
            try std.testing.expectEqual(pos2, sp.parser.pos);
            try std.testing.expectEqual(@as(u16, 1), sp.ns_rem);
            try std.testing.expectError(error.MisplacedOptRecord, sp.nextAuthority());
        }
    }
}

test "RFC 2136 UPDATE packet parsing with parseUpdateRData vs normal parseRData (#30)" {
    const Class = @import("types.zig").Class;
    const Opcode = @import("types.zig").Opcode;

    var buf: [512]u8 = undefined;
    var b = try Message.Builder.init(&buf);
    // ZONE 区（QDCOUNT=1）：example.com SOA IN
    try b.addQuestion("example.com", .SOA, @backingInt(Class.IN));

    // PREREQUISITE 区（ANCOUNT=4）：
    // 1. RRset 存在性前提（值无关，CLASS ANY, TYPE A, RDLENGTH=0）
    try b.addRecordRaw("www.example.com", @backingInt(Type.A), @backingInt(Class.ANY), 0, "");
    // 2. 名称未使用前提（CLASS NONE, TYPE ANY, RDLENGTH=0）
    try b.addRecordRaw("new.example.com", @backingInt(Type.ANY), @backingInt(Class.NONE), 0, "");
    // 3. RRset 存在性前提（值相关，CLASS IN, TYPE A, RDLENGTH=4）
    try b.addARecord("www.example.com", 0, .{ 192, 0, 2, 10 });
    // 4. RRset 不存在前提（CLASS NONE, TYPE TXT, RDLENGTH=0）
    try b.addRecordRaw("www.example.com", @backingInt(Type.TXT), @backingInt(Class.NONE), 0, "");

    // UPDATE 区（NSCOUNT=4）：
    try b.setSection(.authority);
    // 1. 删除指定 A 记录（CLASS NONE + 4B IPv4）
    try b.addRecordRaw("www.example.com", @backingInt(Type.A), @backingInt(Class.NONE), 0, &[_]u8{ 192, 0, 2, 10 });
    // 2. 删除指定 TXT 记录（CLASS NONE + character-string）
    try b.addRecordRaw("www.example.com", @backingInt(Type.TXT), @backingInt(Class.NONE), 0, "\x06v=spf1");
    // 3. 删除指定 CNAME（CLASS NONE + 指向偏移 12 "example.com" 的压缩指针）
    try b.addRecordRaw("alias.example.com", @backingInt(Type.CNAME), @backingInt(Class.NONE), 0, "\x03www\xC0\x0C");
    // 4. 删除整个 RRset（CLASS ANY + TYPE A + 空 RDATA）
    try b.addRecordRaw("old.example.com", @backingInt(Type.A), @backingInt(Class.ANY), 0, "");

    // ADDITIONAL 区（ARCOUNT=1）：OPT
    try b.setEdns(.{ .udp_payload_size = 1232 });

    const pkt = b.finish(.{ .id = 0x2136, .opcode = @backingInt(Opcode.UPDATE) });
    const msg = try Message.parse(pkt);
    try std.testing.expectEqual(@backingInt(Opcode.UPDATE), msg.header.opcode);

    var secs = msg.sections();
    const zone = (try secs.nextQuestion()).?;
    try std.testing.expectEqual(Type.SOA, zone.qtype);
    try std.testing.expectEqual(@backingInt(Class.IN), zone.qclass);

    // PREREQUISITE 区
    const pre1 = (try secs.nextAnswer()).?;
    try std.testing.expectError(error.InvalidClass, secs.parseRData(pre1)); // 普通 parseRData 仍拒 CLASS ANY
    try std.testing.expect((try secs.parseUpdateRData(pre1)) == null);

    const pre2 = (try secs.nextAnswer()).?;
    try std.testing.expectError(error.InvalidClass, secs.parseRData(pre2)); // 普通 parseRData 仍拒 CLASS NONE
    try std.testing.expect((try secs.parseUpdateRData(pre2)) == null);

    const pre3 = (try secs.nextAnswer()).?;
    const pre3_rd = (try secs.parseUpdateRData(pre3)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 10 }, &pre3_rd.A);

    const pre4 = (try secs.nextAnswer()).?;
    try std.testing.expect((try secs.parseUpdateRData(pre4)) == null);

    // UPDATE 区
    const up1 = (try secs.nextAuthority()).?;
    try std.testing.expectError(error.InvalidClass, secs.parseRData(up1));
    const up1_rd = (try secs.parseUpdateRData(up1)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 10 }, &up1_rd.A);

    const up2 = (try secs.nextAuthority()).?;
    const up2_rd = (try secs.parseUpdateRData(up2)).?;
    var txt_it = up2_rd.TXT.iterator();
    try std.testing.expectEqualStrings("v=spf1", (try txt_it.next()).?);
    try std.testing.expect((try txt_it.next()) == null);

    const up3 = (try secs.nextAuthority()).?;
    const up3_rd = (try secs.parseUpdateRData(up3)).?;
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("www.example.com", try up3_rd.CNAME.str(&nbuf));

    const up4 = (try secs.nextAuthority()).?;
    try std.testing.expect((try secs.parseUpdateRData(up4)) == null);

    // ADDITIONAL 区
    try secs.skipAdditionals();
    try secs.expectEnd();
    try std.testing.expectEqual(@as(u16, 1232), secs.edns().?.udp_payload_size);
}

test "CompactBuilder and in-place XDP rewrite preserve compression and EDNS slices" {
    try std.testing.expect(@sizeOf(Message.CompactBuilder) <= 64);

    // 构造带 EDNS ECS + Client/Server Cookie 的查询，并在同一缓冲区原地改写为含 2 条 A 记录的响应
    var pkt: [128]u8 = undefined;
    const query_len = blk: {
        var qb = try Message.CompactBuilder.init(&pkt);
        try qb.addQuestion("www.example.com", .A, 1);
        try qb.setEdns(.{
            .udp_payload_size = 1232,
            .ecs = .{ .family = 1, .source_prefix = 24, .scope_prefix = 0, .address = &[_]u8{ 198, 51, 100 } },
            .cookie = .{ .client = .{ 1, 2, 3, 4, 5, 6, 7, 8 }, .server = "SRV12345" },
        });
        break :blk qb.finish(.{ .id = 0x4242, .rd = 1 }).len;
    };

    const query_view = pkt[0..query_len];
    const req = try Message.parse(query_view);
    var secs = req.sections();
    const q = (try secs.nextQuestion()).?;
    try secs.skipAnswers();
    try secs.skipAuthorities();
    try secs.skipAdditionals();
    try secs.expectEnd();
    const req_edns = secs.edns().?;

    // 原地缓冲区大小刻意设为 query_len + 32，使 setEdns 尾部预留区与原请求 OPT 载荷发生重叠
    var rb = try Message.CompactBuilder.init(pkt[0 .. query_len + 32]);
    var reply_edns = req_edns;
    reply_edns.ecs.?.scope_prefix = 24;
    try rb.setEdns(reply_edns);
    try rb.addQuestionFrom(query_view, q);
    try rb.addARecord("www.example.com", 60, .{ 93, 184, 216, 34 });
    try rb.addARecord("www.example.com.", 60, .{ 93, 184, 216, 35 });
    const resp = rb.finish(.{ .id = req.header.id, .rd = req.header.rd, .qr = 1, .aa = 1 });

    // 12(hdr) + 17(qname)+4 + 2*(2(ptr)+10+4) + 42(opt) = 107 字节（两条 A 均压缩为 0xC00C）
    try std.testing.expectEqual(@as(usize, 107), resp.len);
    const parsed_resp = try Message.parse(resp);
    try std.testing.expectEqual(@as(u16, 2), parsed_resp.header.ancount);
    const out_edns = (try parsed_resp.findEdns()).?;
    try std.testing.expectEqual(@as(u8, 24), out_edns.ecs.?.scope_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 198, 51, 100 }, out_edns.ecs.?.address);
    try std.testing.expectEqualStrings("SRV12345", out_edns.cookie.?.server);

    // 偏移 256 处的后缀使压缩指针编码为 0xC1 0x00（末字节恰好为 0x00），addQuestionFrom 不得误判为未压缩根结尾
    var ptr_msg: [320]u8 = @splat(0);
    ptr_msg[0..12].* = Header.encode(.{ .id = 0x77, .qdcount = 3 });
    var off: usize = 12;
    for (0..3) |_| {
        ptr_msg[off] = 63;
        @memset(ptr_msg[off + 1 ..][0..63], 'x');
        off += 64;
    }
    ptr_msg[off] = 33;
    @memset(ptr_msg[off + 1 ..][0..33], 'y');
    off += 34;
    ptr_msg[off] = 0;
    off += 1;
    mem.writeInt(u16, ptr_msg[off..][0..2], @backingInt(Type.TXT), .big);
    mem.writeInt(u16, ptr_msg[off + 2 ..][0..2], 1, .big);
    off += 4;
    ptr_msg[off] = 12;
    @memset(ptr_msg[off + 1 ..][0..12], 'z');
    off += 13;
    try std.testing.expectEqual(@as(usize, 256), off);
    const suffix = "\x07example\x03com\x00";
    @memcpy(ptr_msg[off..][0..suffix.len], suffix);
    off += suffix.len;
    mem.writeInt(u16, ptr_msg[off..][0..2], @backingInt(Type.TXT), .big);
    mem.writeInt(u16, ptr_msg[off + 2 ..][0..2], 1, .big);
    off += 4;
    @memcpy(ptr_msg[off..][0..6], "\x03www\xc1\x00");
    off += 6;
    mem.writeInt(u16, ptr_msg[off..][0..2], @backingInt(Type.A), .big);
    mem.writeInt(u16, ptr_msg[off + 2 ..][0..2], 1, .big);
    off += 4;

    var mp = Parser.init(ptr_msg[0..off]);
    _ = (try mp.nextQuestion()).?;
    _ = (try mp.nextQuestion()).?;
    const q2 = (try mp.nextQuestion()).?;
    try std.testing.expectEqual(@as(u8, 0), ptr_msg[q2.qname_end_pos - 1]);

    var out_c100: [128]u8 = undefined;
    var cb = try Message.CompactBuilder.init(&out_c100);
    try cb.addQuestionFrom(ptr_msg[0..off], q2);
    try cb.addARecord("www.example.com", 60, .{ 1, 1, 1, 1 });
    const c100_pkt = cb.finish(.{ .id = 0x77, .qr = 1 });
    var check_mp = Parser.init(c100_pkt);
    const echoed_q = (try check_mp.nextQuestion()).?;
    try std.testing.expect(try check_mp.nameEqualsAt(echoed_q.name_pos, "www.example.com"));

    // 重叠滑动缓冲区（如原地前置 2 字节 TCP 长度头）：d_addr > s_addr 时不得踩坏 QNAME
    var overlap_buf: [96]u8 = undefined;
    const udp_q_len = blk2: {
        var ub = try Message.CompactBuilder.init(&overlap_buf);
        try ub.addQuestion("ns1.example.org", .AAAA, 1);
        break :blk2 ub.finish(.{ .id = 0x99 }).len;
    };
    const udp_parsed = try Message.parse(overlap_buf[0..udp_q_len]);
    var udp_mp = Parser.init(udp_parsed.buffer);
    const udp_q = (try udp_mp.nextQuestion()).?;
    var tcp_b = try Message.CompactBuilder.initTcp(&overlap_buf);
    try tcp_b.addQuestionFrom(overlap_buf[0..udp_q_len], udp_q);
    const tcp_framed = tcp_b.finish(.{ .id = 0x99, .qr = 1 });
    const tcp_msg = try Message.parseTcp(tcp_framed);
    var tcp_mp = Parser.init(tcp_msg.buffer);
    const tcp_q = (try tcp_mp.nextQuestion()).?;
    try std.testing.expect(try tcp_mp.nameEqualsAt(tcp_q.name_pos, "ns1.example.org"));
}
