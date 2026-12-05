const std = @import("std");
const mem = std.mem;
const Header = @import("header.zig").Header;
const ECSData = @import("types.zig").ECSData;
const CookieData = @import("types.zig").CookieData;
const ExtendedRcode = @import("types.zig").ExtendedRcode;
const Type = @import("types.zig").Type;
const Class = @import("types.zig").Class;
const parseECS = @import("rdata.zig").parseECS;
const parseCookie = @import("rdata.zig").parseCookie;
const parseOptOptions = @import("rdata.zig").parseOptOptions;
const parseOptOptionsInto = @import("rdata.zig").parseOptOptionsInto;
const validateOptOptionsForEncode = @import("rdata.zig").validateOptOptionsForEncode;
const OptOptions = @import("rdata.zig").OptOptions;
const OptOptionIterator = @import("rdata.zig").OptOptionIterator;
const RData = @import("rdata.zig").RData;
const NameCursor = @import("name.zig").NameCursor;
const skipNameAt = @import("name.zig").skipName;
const formatDnsNameInMessage = @import("name.zig").formatDnsNameInMessage;
const validateMessageOffset = @import("name.zig").validateMessageOffset;
const POINTER_FLOOR = @import("name.zig").MESSAGE_POINTER_FLOOR;
const Error = @import("errors.zig").Error;

pub const Question = struct {
    name_pos: usize, // Where the owner name starts in the buffer (for zero-copy echo / name resolution)
    qname_end_pos: usize, // Where the name ends in the buffer
    qtype: Type,
    qclass: u16,

    pub fn classEnum(self: Question) Class {
        return @fromBackingInt(self.qclass);
    }
};

pub const ResourceRecord = struct {
    name_pos: usize, // Where the owner name starts in the buffer (for name resolution / OPT root check)
    name_end_pos: usize,
    rtype: Type,
    class: u16,
    ttl: u32,
    rdlength: u16,
    rdata: []const u8, // Slice pointing into the original packet
    rdata_offset: usize, // Absolute offset of rdata within the packet (for name resolution)

    pub fn classEnum(self: ResourceRecord) Class {
        return @fromBackingInt(self.class);
    }

    /// RFC 2181 §8: 收到的 TTL 是 31 位无符号；最高位置位时应视为 0。
    /// 保留原始 `ttl` 不变，缓存/回显请使用此规范化值。
    ///
    /// OPT（类型 41）除外：RFC 6891 §6.1.3 把 TTL 字段挪作扩展 RCODE(8) + 版本(8) +
    /// flags(16)，扩展 RCODE ≥128 时最高位本就置位。对其套用 RFC 2181 会把 DO/版本/
    /// 扩展 RCODE 一起清零，故原样返回；OPT 本来也没有可缓存的 TTL 语义。
    pub fn effectiveTtl(self: ResourceRecord) u32 {
        if (self.rtype == .OPT) return self.ttl;
        return if (self.ttl > 0x7FFFFFFF) 0 else self.ttl;
    }
};

/// EDNS(0) OPT 记录参数（RFC 6891 / 7871 / 7873 / 9824）。
/// 注意：`options_raw` 为解析侧（`fromOpt` / `findEdns`）保存的只读原始 OPT RDATA 切片，
/// 按 RFC 6891 §6.1.2 响应端不得盲目回显未知请求选项，故默认编码侧只写出显式指定的 `ecs`、`cookie` 与 `extra_options`；
/// 若透明代理/转发器需保留非 ECS/COOKIE 的其余原始 TLV，可调用零拷贝的 `preservingOptions()` 或带缓冲拷贝的 `withPreservedOptions(out_buf)`。
pub const EdnsParams = struct {
    udp_payload_size: u16 = 1232, // 存于 OPT 记录的 CLASS 字段
    extended_rcode: u8 = 0, // 扩展 RCODE 高 8 位（存于 TTL[31:24]）
    version: u8 = 0, // EDNS 版本（存于 TTL[23:16]）
    dnssec_ok: bool = false, // DO 标志（存于 TTL flags 最高位 0x8000）
    preserve_raw_options: bool = false, // 置 true 时编码侧自动写出 options_raw 中除 ECS/COOKIE 外的其余原始 TLV
    z_flags: u15 = 0, // 其余 15 位 EDNS 标志（RFC 6891 §6.1.4 Z 位 / RFC 9824 CO=0x4000），默认置 0
    ecs: ?ECSData = null, // 若设置则写入 ECS 选项
    cookie: ?CookieData = null, // 若设置则写入 COOKIE 选项（RFC 7873）
    extra_options: []const u8 = "", // 构造时追加在 ECS/COOKIE 之后的预编码 TLV（如 EDE/NSID/Padding）
    options_raw: []const u8 = "", // 解析时保留完整原始 OPT RDATA 切片，供 optionsIterator 零拷贝遍历

    /// RFC 6891 §6.2.3: 请求方声明的 UDP 载荷小于 512 字节时，必须按 512 字节对待。
    pub fn effectiveUdpPayloadSize(self: EdnsParams) u16 {
        return @max(self.udp_payload_size, 512);
    }

    /// 合并 Header 低 4 位 RCODE 与 OPT 高 8 位 extended_rcode 为完整 12 位响应码（RFC 6891 §6.1.3）。
    pub fn fullRcode(self: EdnsParams, header: Header) ExtendedRcode {
        return ExtendedRcode.fromParts(header.rcode, self.extended_rcode);
    }

    /// 将 12 位扩展响应码（如 BADVERS=16、BADCOOKIE=23）拆分写入 Header.rcode 与 Edns.extended_rcode。
    pub fn setFullRcode(self: *EdnsParams, header: *Header, rc: ExtendedRcode) void {
        const parts = rc.split();
        header.rcode = parts.header_rcode;
        self.extended_rcode = parts.extended_rcode;
    }

    /// 遍历解析所得 OPT 记录中的全部原始 EDNS 选项 TLV（含 EDE/NSID/Padding 及未知选项）。
    pub inline fn optionsIterator(self: *const EdnsParams) OptOptionIterator {
        return .{ .raw = self.options_raw };
    }

    /// 返回在编码时自动原样保留 `options_raw` 中非 `ECS(8)` / `COOKIE(10)` 选项的副本（无需额外缓冲区）。
    /// 传入 `Builder.setEdns` / `updateEdns` / `addOptRecord` 时会立即校验并冻结写出到 `Builder` 缓冲区（无延迟 `unreachable` 风险；
    /// 若需在调用 `Builder` 之前提前释放或覆写原请求缓冲，请改用 `withPreservedOptions(out_buf)`）。
    pub fn preservingOptions(self: EdnsParams) EdnsParams {
        var res = self;
        res.preserve_raw_options = true;
        return res;
    }

    /// 将 `options_raw` 中除已结构化的 `ECS(8)` 与 `COOKIE(10)` 之外的其余原始 TLV（连同已设置的 `extra_options`），
    /// 以及 `ecs.address` 与 `cookie.server` 一并拷入 `out_buf`，彻底脱离原请求报文缓冲区。
    /// 返回已更新全部切片引用并清空 `options_raw` 的新 `Edns` 副本，供代理/转发器在释放或复用原请求缓冲后重编码
    /// （只需保证 `out_buf` 存活至 `Builder.setEdns` / `addOptRecord` 返回）。
    /// 注意：`out_buf` 不得与源切片（`options_raw` / `extra_options` / `ecs.address` / `cookie.server`）部分重叠；
    /// 允许完全独立的缓冲，或对本函数自身返回的已脱离副本传入同一 `out_buf` 做幂等复调。
    pub fn withPreservedOptions(self: EdnsParams, out_buf: []u8) Error!EdnsParams {
        var res = self;
        res.preserve_raw_options = false;
        res.options_raw = "";
        var wpos: usize = 0;
        if (self.options_raw.len > 0) {
            var it = self.optionsIterator();
            while (try it.next()) |opt| {
                if (opt.code == .ECS or opt.code == .COOKIE) continue;
                const need = 4 + opt.data.len;
                if (need > out_buf.len - wpos) return Error.BufferTooSmall;
                mem.writeInt(u16, out_buf[wpos..][0..2], @backingInt(opt.code), .big);
                mem.writeInt(u16, out_buf[wpos + 2 ..][0..2], @intCast(opt.data.len), .big);
                @memcpy(out_buf[wpos + 4 ..][0..opt.data.len], opt.data);
                wpos += need;
            }
        }
        if (self.extra_options.len > 0) {
            if (self.extra_options.len > out_buf.len - wpos) return Error.BufferTooSmall;
            if (wpos != 0 or out_buf.ptr != self.extra_options.ptr) {
                mem.copyForwards(u8, out_buf[wpos..][0..self.extra_options.len], self.extra_options);
            }
            wpos += self.extra_options.len;
        }
        if (wpos > 0) {
            const extra = try validateOptOptionsForEncode(out_buf[0..wpos]);
            if (self.ecs != null and extra.has_ecs) return Error.MalformedECS;
            if (self.cookie != null and extra.has_cookie) return Error.MalformedCookie;
        }
        res.extra_options = out_buf[0..wpos];
        if (res.ecs) |*ecs| {
            if (ecs.address.len > out_buf.len - wpos) return Error.BufferTooSmall;
            const dst = out_buf[wpos..][0..ecs.address.len];
            if (ecs.address.len > 0 and dst.ptr != ecs.address.ptr) {
                mem.copyForwards(u8, dst, ecs.address);
            }
            ecs.address = dst;
            wpos += ecs.address.len;
        }
        if (res.cookie) |*cookie| {
            if (cookie.server.len > out_buf.len - wpos) return Error.BufferTooSmall;
            const dst = out_buf[wpos..][0..cookie.server.len];
            if (cookie.server.len > 0 and dst.ptr != cookie.server.ptr) {
                mem.copyForwards(u8, dst, cookie.server);
            }
            cookie.server = dst;
            wpos += cookie.server.len;
        }
        return res;
    }

    /// 校验本 Edns 配置并返回编码整条 OPT 记录所需的线格式字节数（11 字节固定头 + RDATA）。
    pub fn wireLen(self: *const EdnsParams) Error!usize {
        var rdlen: usize = 0;
        if (self.ecs) |ecs| {
            const max_prefix: u8 = switch (ecs.family) {
                1 => 32,
                2 => 128,
                else => return Error.MalformedECS,
            };
            if (ecs.source_prefix > max_prefix or ecs.scope_prefix > max_prefix) return Error.MalformedECS;
            const addr_len = (@as(usize, ecs.source_prefix) + 7) / 8;
            if (ecs.address.len < addr_len) return Error.MalformedECS;
            rdlen += 8 + addr_len;
        }
        if (self.cookie) |cookie| {
            if (cookie.server.len != 0 and (cookie.server.len < 8 or cookie.server.len > 32)) return Error.MalformedCookie;
            rdlen += 12 + cookie.server.len;
        }
        if (self.preserve_raw_options and self.options_raw.len > 0) {
            var it = self.optionsIterator();
            while (try it.next()) |opt| {
                if (opt.code == .ECS or opt.code == .COOKIE) continue;
                rdlen += 4 + opt.data.len;
            }
        }
        if (self.extra_options.len > 0) {
            const extra = try validateOptOptionsForEncode(self.extra_options);
            if (self.ecs != null and extra.has_ecs) return Error.MalformedECS;
            if (self.cookie != null and extra.has_cookie) return Error.MalformedCookie;
            rdlen += self.extra_options.len;
        }
        if (rdlen > 0xFFFF) return Error.MessageTooLong;
        return 11 + rdlen;
    }

    pub fn fromOptWithOptions(rr: ResourceRecord, options: OptOptions) EdnsParams {
        return .{
            .udp_payload_size = rr.class,
            .extended_rcode = @truncate(rr.ttl >> 24),
            .version = @truncate(rr.ttl >> 16),
            .dnssec_ok = (rr.ttl & 0x8000) != 0,
            .z_flags = @truncate(rr.ttl & 0x7FFF),
            .ecs = options.ecs,
            .cookie = options.cookie,
            .options_raw = rr.rdata,
        };
    }

    /// 从已解析的 OPT 记录解码 EDNS 参数（RFC 6891 §6.1.3）。
    /// CLASS 字段承载 UDP 载荷大小；TTL 承载 扩展 RCODE 高 8 位 / 版本 / flags。
    /// RDATA 中若含 ECS / COOKIE 选项则一并解出（RFC 7871 / 7873），并保留完整 options_raw。
    pub fn fromOpt(rr: ResourceRecord) Error!EdnsParams {
        if (rr.rtype != .OPT) return Error.InvalidType;
        // RFC 6891 §6.1.2: OPT 的 owner name 必须为未压缩单字节根（0x00，线格式长度恰为 1）。
        if (rr.name_end_pos -| rr.name_pos != 1) return Error.MalformedName;
        const options = try parseOptOptions(rr.rdata);
        return fromOptWithOptions(rr, options);
    }

    pub inline fn parseOptInto(rr: ResourceRecord, out: *?EdnsParams) Error!void {
        if (rr.rtype != .OPT) return Error.InvalidType;
        if (rr.name_end_pos -| rr.name_pos != 1) return Error.MalformedName;
        out.* = .{
            .udp_payload_size = rr.class,
            .extended_rcode = @truncate(rr.ttl >> 24),
            .version = @truncate(rr.ttl >> 16),
            .dnssec_ok = (rr.ttl & 0x8000) != 0,
            .z_flags = @truncate(rr.ttl & 0x7FFF),
            .options_raw = rr.rdata,
        };
        errdefer out.* = null;
        try parseOptOptionsInto(rr.rdata, &out.*.?.ecs, &out.*.?.cookie);
    }
};

const TopEdns = EdnsParams;

pub fn CountedIterator(comptime T: type) type {
    return struct {
        parser: *MessageParser,
        remaining: usize,

        pub fn next(self: *@This()) Error!?T {
            if (self.remaining == 0) return null;

            const item = try switch (T) {
                Question => self.parser.nextQuestion(),
                ResourceRecord => self.parser.nextRR(),
                else => @compileError("CountedIterator only supports Question or ResourceRecord"),
            };
            if (item == null) return error.PacketTooShort;

            self.remaining -= 1;
            return item;
        }
    };
}

pub const MessageParser = struct {
    buffer: []const u8,
    pos: usize,

    pub const QuestionIterator = CountedIterator(Question);
    pub const RRIterator = CountedIterator(ResourceRecord);

    pub fn init(raw: []const u8) MessageParser {
        return .{ .buffer = raw, .pos = 12 }; // Start after Header
    }

    inline fn checkBufferBounds(self: *const MessageParser) Error!void {
        if (self.buffer.len < 12) return error.PacketTooShort;
        if (self.buffer.len > 0xFFFF) return error.MessageTooLong;
    }

    /// Skips a DNS name (including compression pointers) without copying it.
    /// Crucial for jumping to the Type/Class fields.
    ///
    /// 委托给 `name.skipName`：压缩指针会被**跟随并完整校验**（RFC 1035 §2.3.4 / §4.1.4 的
    /// 标签 ≤63 / 整名 ≤255 含根、目标越界、指向 header、禁止前向跳转、指针成环），而 `pos`
    /// 仍落在线格式结束处（指针后 2 字节）。每个名字上限（≤255 字节、≤128 跳）天然保证整包线性复杂度。
    fn skipName(self: *MessageParser) !void {
        self.pos = try skipNameAt(self.buffer, self.pos, POINTER_FLOOR);
    }

    /// Parses the next Question in the packet
    pub fn nextQuestion(self: *MessageParser) Error!?Question {
        try self.checkBufferBounds();
        if (self.pos >= self.buffer.len) return null;

        const name_pos = self.pos;
        errdefer self.pos = name_pos;
        try self.skipName();
        const end_name = self.pos;

        if (self.pos + 4 > self.buffer.len) return error.PacketTooShort;

        const qtype: Type = @fromBackingInt(mem.readInt(u16, self.buffer[self.pos..][0..2], .big));
        const qclass = mem.readInt(u16, self.buffer[self.pos + 2 ..][0..2], .big);
        self.pos += 4;

        return Question{
            .name_pos = name_pos,
            .qname_end_pos = end_name,
            .qtype = qtype,
            .qclass = qclass,
        };
    }

    /// Parses the next Resource Record (Answer/Authority/Additional)
    pub fn nextRR(self: *MessageParser) Error!?ResourceRecord {
        try self.checkBufferBounds();
        if (self.pos >= self.buffer.len) return null;

        const name_pos = self.pos;
        errdefer self.pos = name_pos;
        if (name_pos >= POINTER_FLOOR and self.buffer[name_pos] == 0) {
            self.pos = name_pos + 1;
        } else {
            try self.skipName();
        }
        const end_name = self.pos;

        if (self.pos + 10 > self.buffer.len) return error.PacketTooShort;

        const rtype: Type = @fromBackingInt(mem.readInt(u16, self.buffer[self.pos..][0..2], .big));
        const class = mem.readInt(u16, self.buffer[self.pos + 2 ..][0..2], .big);
        const ttl = mem.readInt(u32, self.buffer[self.pos + 4 ..][0..4], .big);
        const rdlen = mem.readInt(u16, self.buffer[self.pos + 8 ..][0..2], .big);

        // Check rdlength before advancing position
        if (self.pos + 10 + rdlen > self.buffer.len) return error.PacketTooShort;

        self.pos += 10;
        const rdata_offset = self.pos;
        const rdata = self.buffer[self.pos .. self.pos + rdlen];
        self.pos += rdlen;

        return ResourceRecord{
            .name_pos = name_pos,
            .name_end_pos = end_name,
            .rtype = rtype,
            .class = class,
            .ttl = ttl,
            .rdlength = rdlen,
            .rdata = rdata,
            .rdata_offset = rdata_offset,
        };
    }

    pub fn questions(self: *MessageParser, count: usize) QuestionIterator {
        return .{
            .parser = self,
            .remaining = count,
        };
    }

    pub fn resourceRecords(self: *MessageParser, count: usize) RRIterator {
        return .{
            .parser = self,
            .remaining = count,
        };
    }

    pub fn skipQuestions(self: *MessageParser, count: usize) !void {
        try self.checkBufferBounds();
        const saved_pos = self.pos;
        errdefer self.pos = saved_pos;
        var remaining = count;
        while (remaining > 0) : (remaining -= 1) {
            if ((try self.nextQuestion()) == null) return error.PacketTooShort;
        }
    }

    pub fn skipResourceRecords(self: *MessageParser, count: usize) !void {
        try self.checkBufferBounds();
        const saved_pos = self.pos;
        errdefer self.pos = saved_pos;
        var remaining = count;
        while (remaining > 0) : (remaining -= 1) {
            if ((try self.nextRR()) == null) return error.PacketTooShort;
        }
    }

    /// 跳过 Answer / Authority 等非附加区资源记录，同时按 RFC 6891 §6.1.1 拒绝混入其中的 OPT 记录。
    pub fn skipNonAdditionalRecords(self: *MessageParser, count: usize) Error!void {
        try self.checkBufferBounds();
        const saved_pos = self.pos;
        errdefer self.pos = saved_pos;
        var remaining = count;
        while (remaining > 0) : (remaining -= 1) {
            const rr = (try self.nextRR()) orelse return error.PacketTooShort;
            if (rr.rtype == .OPT) return error.MisplacedOptRecord;
        }
    }

    /// 校验报文长度合法（12..65535）且解析游标已精确抵达报文末尾，不存在未声明的尾随字节。
    /// 注意：`findOptRecord` / `findECS` / `findCookie` / `findEdns` 在副本上扫描（`*const MessageParser`），
    /// 不会推进 `self.pos`；如需扫描附加区 EDNS 并同时推进游标供 `expectEnd` 校验，请用 `consumeEdns`
    /// 或整包严格入口 `Message.findEdns()` / `SectionParser.expectEnd()`。
    pub fn expectEnd(self: *const MessageParser) Error!void {
        try self.checkBufferBounds();
        if (self.pos != self.buffer.len) return error.TrailingBytes;
    }

    /// **快路径**：返回附加区第一个 OPT 记录，遇到即停。
    /// 不检测第二个 OPT，也不校验 owner name 为根——即不做 RFC 6891 §6.1.1 的
    /// FORMERR 判定。只在你已用别的手段确认过报文合法时使用；
    /// 面向不可信输入的严格入口是 `findEdns`（或整包严格入口 `Message.findEdns`）。
    pub fn findOptRecord(self: *const MessageParser, count: usize) !?ResourceRecord {
        try self.checkBufferBounds();
        var scan = self.*;
        var remaining = count;
        while (remaining > 0) : (remaining -= 1) {
            const rr = (try scan.nextRR()) orelse return error.PacketTooShort;
            if (rr.rtype == .OPT) return rr;
        }
        return null;
    }

    /// **快路径**：返回第一个 OPT 中的 ECS（RFC 7871）。
    /// 与 `findOptRecord` 同样跳过 RFC 6891 §6.1.1 检查（多 OPT / 非根 owner）。
    /// 严格校验且同时要 OPT+ECS+Cookie 时用 `findEdns`（单趟扫描）。
    pub fn findECS(self: *const MessageParser, count: usize) !?ECSData {
        try self.checkBufferBounds();
        var scan = self.*;
        var remaining = count;
        while (remaining > 0) : (remaining -= 1) {
            const rr = (try scan.nextRR()) orelse return error.PacketTooShort;
            if (rr.rtype == .OPT) return parseECS(rr.rdata);
        }
        return null;
    }

    /// **快路径**：返回第一个 OPT 中的 DNS Cookie（RFC 7873）。
    /// 与 `findOptRecord` 同样跳过 RFC 6891 §6.1.1 检查（多 OPT / 非根 owner）。
    /// 严格校验用 `findEdns`。
    pub fn findCookie(self: *const MessageParser, count: usize) !?CookieData {
        try self.checkBufferBounds();
        var scan = self.*;
        var remaining = count;
        while (remaining > 0) : (remaining -= 1) {
            const rr = (try scan.nextRR()) orelse return error.PacketTooShort;
            if (rr.rtype == .OPT) return parseCookie(rr.rdata);
        }
        return null;
    }

    /// `findEdns` / `consumeEdns` 的结果：OPT 记录本身、已识别的 ECS / Cookie 以及单趟解出的完整 `dns.Edns`（`params`），
    /// 无需再次调用 `dns.Edns.fromOpt` 重复遍历 OPT RDATA。
    pub const Edns = struct {
        opt: ResourceRecord,
        ecs: ?ECSData,
        cookie: ?CookieData,
        params: TopEdns,
    };

    /// **严格入口（推进游标）**（RFC 6891 §6.1.1）：单趟消费附加区 `count` 条记录并推进 `self.pos`（出错时回滚 `pos`），
    /// 一次返回 OPT 记录及完整 `Edns` 参数，调用后可直接衔接 `expectEnd()` 而无需二次遍历附加区。
    pub fn consumeEdns(self: *MessageParser, count: usize) Error!?Edns {
        try self.checkBufferBounds();
        const saved_pos = self.pos;
        errdefer self.pos = saved_pos;
        var remaining = count;
        var found: ?Edns = null;
        while (remaining > 0) : (remaining -= 1) {
            const rr = (try self.nextRR()) orelse return error.PacketTooShort;
            if (rr.rtype == .OPT) {
                if (found != null) return error.MultipleOptRecords;
                // RFC 6891 §6.1.1: OPT 的 owner name 必须为根（单个 0 字节）。
                if (rr.name_pos >= self.buffer.len or self.buffer[rr.name_pos] != 0) return error.MalformedName;
                const options = try parseOptOptions(rr.rdata);
                found = .{
                    .opt = rr,
                    .ecs = options.ecs,
                    .cookie = options.cookie,
                    .params = TopEdns.fromOptWithOptions(rr, options),
                };
            }
        }
        return found;
    }

    /// **严格入口（只读副本扫描）**（RFC 6891 §6.1.1）：与 `consumeEdns` 同规则，但不改变 `self.pos`。
    pub fn findEdns(self: *const MessageParser, count: usize) Error!?Edns {
        var scan = self.*;
        return scan.consumeEdns(count);
    }

    pub fn nameEqualsAt(self: *const MessageParser, offset: usize, expected: []const u8) Error!bool {
        try validateMessageOffset(self.buffer, offset);

        var cur = NameCursor.initInMessage(self.buffer, offset);

        mismatch: {
            fast: {
                if (expected.len == 0 or (expected.len == 1 and expected[0] == '.')) {
                    if ((try cur.step(false, true, false)) == null) return true;
                    break :mismatch;
                }
                const want = if (expected.len > 1 and expected[expected.len - 1] == '.')
                    expected[0 .. expected.len - 1]
                else
                    expected;
                if (want.len == 0 or want[0] == '.') break :mismatch;
                if (want[want.len - 1] == '.') {
                    if (want.len >= 2 and want[want.len - 2] == '\\') break :fast;
                    break :mismatch;
                }

                var expected_pos: usize = 0;
                var first_label = true;

                while (try cur.step(false, true, false)) |label| {
                    if (!first_label) {
                        if (expected_pos >= want.len) break :mismatch;
                        if (want[expected_pos] != '.') {
                            if (want[expected_pos] == '\\') break :fast;
                            break :mismatch;
                        }
                        expected_pos += 1;
                    }
                    first_label = false;

                    if (expected_pos + label.len > want.len) break :mismatch;
                    for (label, want[expected_pos .. expected_pos + label.len]) |lb, wb| {
                        if (wb == '\\') break :fast;
                        if (wb == '.' or std.ascii.toLower(lb) != std.ascii.toLower(wb)) break :mismatch;
                    }
                    expected_pos += label.len;
                }

                return expected_pos == want.len;
            }

            // 转义路径（RFC 1035 §5.1）：回绕游标后逐字节流式解码比对，零栈数组分配。
            cur = NameCursor.initInMessage(self.buffer, offset);
            var i: usize = 0;
            var more_labels = true;
            while (try cur.step(false, true, false)) |label| {
                if (!more_labels or i >= expected.len) break :mismatch;
                for (label) |lb| {
                    if (i >= expected.len or expected[i] == '.') break :mismatch;
                    const wb: u8 = blk: {
                        if (expected[i] == '\\') {
                            i += 1;
                            if (i >= expected.len) break :mismatch;
                            if (std.ascii.isDigit(expected[i])) {
                                if (i + 3 > expected.len or !std.ascii.isDigit(expected[i + 1]) or !std.ascii.isDigit(expected[i + 2])) {
                                    break :mismatch;
                                }
                                const val: u16 = (@as(u16, expected[i] - '0') * 100) +
                                    (@as(u16, expected[i + 1] - '0') * 10) +
                                    (expected[i + 2] - '0');
                                if (val > 255) break :mismatch;
                                i += 3;
                                break :blk @intCast(val);
                            }
                            const esc = expected[i];
                            i += 1;
                            break :blk esc;
                        }
                        const plain = expected[i];
                        i += 1;
                        break :blk plain;
                    };
                    if (std.ascii.toLower(lb) != std.ascii.toLower(wb)) break :mismatch;
                }
                if (i == expected.len) {
                    more_labels = false;
                } else if (expected[i] == '.') {
                    i += 1;
                    if (i == expected.len) more_labels = false;
                } else {
                    break :mismatch;
                }
            }
            return !more_labels;
        }

        try cur.step(false, true, true);
        return false;
    }

    /// Format a DNS name at a specific offset in the packet.
    /// Follows compression pointers and returns dotted format.
    /// 委托给 name.zig 的 `formatDnsNameInMessage`（基于统一的 `NameCursor`，
    /// 按完整报文语义拒绝指向 header 的压缩指针），保留入口 InvalidOffset 语义。
    pub inline fn formatNameAt(self: *const MessageParser, offset: usize, out_buf: []u8) Error![]const u8 {
        try validateMessageOffset(self.buffer, offset);
        return formatDnsNameInMessage(self.buffer, offset, out_buf);
    }

    /// Parse a resource record's RDATA. Domain names inside RDATA are returned as
    /// self-contained `Name` values bound to this parser's buffer, so they resolve
    /// compression pointers without any pointer arithmetic or aliasing assumptions.
    ///
    /// - OPT（类型 41）不是普通 RR：返回 `error.UseEdns`，分流到 `findEdns` / `Edns.fromOpt`。
    /// - 保留类 `0` / `65535` 与伪类 `ANY(255)` / `NONE(254)`（RFC 6895 §3.2）不承载常规数据 RDATA：返回 `error.InvalidClass`。
    /// - 如需解析 RFC 2136 UPDATE 报文的 PREREQUISITE / UPDATE 分区记录，请显式调用 `parseUpdateRData`。
    pub inline fn parseRData(self: *const MessageParser, rr: ResourceRecord) Error!RData {
        try self.checkBufferBounds();
        if (rr.rtype == .OPT) return error.UseEdns;
        if (!Class.isDataClass(rr.class)) {
            return error.InvalidClass;
        }
        return RData.parse(rr.rtype, self.buffer, rr.rdata_offset, rr.rdlength);
    }

    /// 解析 RFC 2136 动态更新报文（Opcode = UPDATE）中 PREREQUISITE（对应 Answer 区）
    /// 与 UPDATE（对应 Authority 区）记录的 RDATA；ZONE 与 ADDITIONAL 分区仍请使用 `parseRData`。
    ///
    /// 允许伪类 `CLASS.NONE(254)` 与 `CLASS.ANY(255)`（保留类 `0` / `65535` 仍返回 `error.InvalidClass`）：
    /// - 携带具体 RDATA 的记录（常规数据类或 `CLASS.NONE` + 非空 RDATA）返回解析后的 `RData`；
    /// - 空 RDATA 前提或批量删除记录（`CLASS.ANY` 或 `CLASS.NONE` + `rdlength == 0`）返回 `null`。
    pub inline fn parseUpdateRData(self: *const MessageParser, rr: ResourceRecord) Error!?RData {
        try self.checkBufferBounds();
        return RData.parseUpdate(rr.rtype, rr.class, self.buffer, rr.rdata_offset, rr.rdlength);
    }
};

test "Question and RR expose owner name start offset" {
    var packet: [128]u8 = undefined;
    @memset(packet[0..12], 0);

    // Question "example.com" 起始于偏移 12
    var pos: usize = 12;
    const qname = "\x07example\x03com\x00";
    @memcpy(packet[pos..][0..qname.len], qname);
    pos += qname.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big);
    pos += 4;

    // RR owner name 起始于此偏移
    const rr_name_pos = pos;
    const rr_name = "\x03www\x07example\x03com\x00";
    @memcpy(packet[pos..][0..rr_name.len], rr_name);
    pos += rr_name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 60, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 4, .big);
    pos += 10;
    @memcpy(packet[pos..][0..4], &[_]u8{ 127, 0, 0, 1 });
    pos += 4;

    var parser = MessageParser.init(packet[0..pos]);
    const q = (try parser.nextQuestion()).?;
    try std.testing.expectEqual(@as(usize, 12), q.name_pos);
    // 起点可直接喂给 name 解析/比较 API
    try std.testing.expect(try parser.nameEqualsAt(q.name_pos, "example.com"));

    const rr = (try parser.nextRR()).?;
    try std.testing.expectEqual(rr_name_pos, rr.name_pos);
    try std.testing.expect(try parser.nameEqualsAt(rr.name_pos, "www.example.com"));
}

test "MessageParser parse question" {
    // 构造 DNS 查询报文
    // Header(12字节) + Question(name + type + class)
    var packet: [100]u8 = undefined;

    // Header: id=1, flags=0x0100 (RD=1), qdcount=1
    mem.writeInt(u16, packet[0..2], 1, .big);
    mem.writeInt(u16, packet[2..4], 0x0100, .big);
    mem.writeInt(u16, packet[4..6], 1, .big); // qdcount
    @memset(packet[6..12], 0);

    // Question: "example.com" + TYPE=A + CLASS=IN
    var pos: usize = 12;
    const name = "\x07example\x03com\x00";
    @memcpy(packet[pos..][0..name.len], name);
    pos += name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big); // A
    pos += 2;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big); // IN
    pos += 2;

    var parser = MessageParser.init(packet[0..pos]);
    const question = (try parser.nextQuestion()).?;

    try std.testing.expectEqual(@as(usize, 25), question.qname_end_pos); // 12 + 13 (name length)
    try std.testing.expectEqual(Type.A, question.qtype);
    try std.testing.expectEqual(@as(u16, 1), question.qclass);
}

test "MessageParser parse resource record" {
    var packet: [100]u8 = undefined;

    // Header
    @memset(packet[0..12], 0);

    // ResourceRecord: "com" + A + IN + ttl=3600 + rdlength=4 + rdata
    var pos: usize = 12;
    const name = "\x03com\x00";
    @memcpy(packet[pos..][0..name.len], name);
    pos += name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big); // A
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big); // IN
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 3600, .big); // TTL
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 4, .big); // RDLENGTH
    pos += 10;
    // RDATA: 127.0.0.1
    packet[pos] = 127;
    packet[pos + 1] = 0;
    packet[pos + 2] = 0;
    packet[pos + 3] = 1;
    pos += 4;

    var parser = MessageParser.init(packet[0..pos]);
    const rr = (try parser.nextRR()).?;

    try std.testing.expectEqual(Type.A, rr.rtype);
    try std.testing.expectEqual(@as(u16, 1), rr.class);
    try std.testing.expectEqual(@as(u32, 3600), rr.ttl);
    try std.testing.expectEqual(@as(u16, 4), rr.rdlength);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 127, 0, 0, 1 }, rr.rdata);
}

test "MessageParser reserved label type returns MalformedName" {
    var packet: [200]u8 = undefined;
    @memset(packet[0..12], 0);

    // 0x40 (64) 与 0x80 (128) 为保留/扩展标签类型，非普通超长标签
    for ([_]u8{ 0x40, 0x80 }) |tag| {
        var pos: usize = 12;
        packet[pos] = tag;
        @memset(packet[pos + 1 ..][0..64], 'a');
        pos += 65;
        packet[pos] = 0; // 结束符

        var parser = MessageParser.init(packet[0..pos]);
        try std.testing.expectError(error.MalformedName, parser.nextQuestion());
    }
}

test "MessageParser name too long error" {
    var packet: [300]u8 = undefined;
    @memset(packet[0..12], 0);

    // 创建超过 255 字节的域名
    var pos: usize = 12;
    var total: usize = 0;
    while (total < 250) : (total += 64) {
        packet[pos] = 63;
        @memset(packet[pos + 1 ..][0..63], 'a');
        pos += 64;
    }
    // 再加一个标签使总长度超过 255
    packet[pos] = 10;
    @memset(packet[pos + 1 ..][0..10], 'b');
    pos += 11;
    packet[pos] = 0;

    var parser = MessageParser.init(packet[0..pos]);
    try std.testing.expectError(error.NameTooLong, parser.nextQuestion());
}

test "MessageParser packet too short" {
    var packet: [20]u8 = undefined;
    @memset(packet[0..12], 0);

    // 不完整的域名（标签长度超出数据包）
    packet[12] = 10; // 声称 10 字节
    @memset(packet[13..20], 'a'); // 只有 7 字节

    var parser = MessageParser.init(&packet);
    try std.testing.expectError(error.PacketTooShort, parser.nextQuestion());
}

test "MessageParser rrdata too long" {
    var packet: [100]u8 = undefined;
    @memset(packet[0..12], 0);

    var pos: usize = 12;
    const name = "\x03com\x00";
    @memcpy(packet[pos..][0..name.len], name);
    pos += name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big); // A
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big); // IN
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 3600, .big); // TTL
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 100, .big); // RDLENGTH=100 (超过剩余空间)

    var parser = MessageParser.init(packet[0 .. pos + 10]);
    try std.testing.expectError(error.PacketTooShort, parser.nextRR());
}

test "MessageParser nextQuestion returns null at end" {
    var packet: [20]u8 = undefined;
    @memset(packet[0..12], 0);
    packet[12] = 0; // 空域名
    mem.writeInt(u16, packet[13..][0..2], 1, .big); // A
    mem.writeInt(u16, packet[15..][0..2], 1, .big); // IN

    var parser = MessageParser.init(packet[0..17]);
    _ = try parser.nextQuestion();
    try std.testing.expect((try parser.nextQuestion()) == null);
}

test "MessageParser nextRR returns null at end" {
    var packet: [30]u8 = undefined;
    @memset(packet[0..12], 0);
    packet[12] = 0; // 空域名
    mem.writeInt(u16, packet[13..][0..2], 1, .big); // A
    mem.writeInt(u16, packet[15..][0..2], 1, .big); // IN
    mem.writeInt(u32, packet[17..][0..4], 3600, .big); // TTL
    mem.writeInt(u16, packet[21..][0..2], 0, .big); // RDLENGTH=0

    var parser = MessageParser.init(packet[0..23]);
    _ = try parser.nextRR();
    try std.testing.expect((try parser.nextRR()) == null);
}

test "MessageParser with compression pointer" {
    var packet: [100]u8 = @splat(0);

    // 第一个 Question（偏移 12）："com\x00" + NS + IN（总长 5+4=9，结束于 21）
    packet[12] = 3;
    @memcpy(packet[13..16], "com");
    packet[16] = 0;
    mem.writeInt(u16, packet[17..19], 2, .big); // NS
    mem.writeInt(u16, packet[19..21], 1, .big); // IN

    // 第二个 Question（偏移 21）："example" + 指向偏移 12 ("com") 的向后压缩指针
    var pos: usize = 21;
    packet[pos] = 7;
    @memcpy(packet[pos + 1 ..][0..7], "example");
    pos += 8;
    packet[pos] = 0xC0;
    packet[pos + 1] = 12;
    pos += 2;

    mem.writeInt(u16, packet[pos..][0..2], 1, .big); // A
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big); // IN
    pos += 4;

    var parser = MessageParser.init(packet[0..pos]);
    _ = (try parser.nextQuestion()).?;
    const question = (try parser.nextQuestion()).?;

    try std.testing.expectEqual(Type.A, question.qtype);
    try std.testing.expectEqual(@as(u16, 1), question.qclass);
    // 名字止于指针之后（31），而非指针目标之后。
    try std.testing.expectEqual(@as(usize, 31), question.qname_end_pos);
}

test "MessageParser rejects compression pointer into the header" {
    // 域名不可能起始于 12 字节 header 内；指向 header 的 QNAME 是畸形输入，
    // 必须在 skip 阶段就被拒（快路径服务端只 skip 不展开）。
    var packet: [32]u8 = undefined;
    @memset(&packet, 0);
    packet[12] = 0xC0;
    packet[13] = 0x02; // 指向偏移 2（header 内）
    var parser = MessageParser.init(&packet);
    try std.testing.expectError(error.InvalidOffset, parser.nextQuestion());
}

test "MessageParser skipName validates the name behind a pointer" {
    // 指针目标处（更早偏移 12）是保留标签类型 0x40：只跳过不展开会放行。
    var packet: [96]u8 = @splat(0);
    packet[12] = 0x40; // 偏移 12 处为保留/扩展标签类型
    // 偏移 80 处放置指向更早偏移 12 的压缩指针
    packet[80] = 0xC0;
    packet[81] = 12;
    var parser = MessageParser.init(&packet);
    parser.pos = 80;
    try std.testing.expectError(error.MalformedName, parser.nextQuestion());

    // 指针成环或前向跳转同样必须在 skip 阶段被拒，而不是靠下游兜底。
    var loop: [32]u8 = undefined;
    @memset(&loop, 0);
    loop[12] = 0xC0;
    loop[13] = 14;
    loop[14] = 0xC0;
    loop[15] = 12;
    var loop_parser = MessageParser.init(&loop);
    try std.testing.expectError(error.MalformedName, loop_parser.nextQuestion());
}

test "MessageParser enforces 255 including root on parse (RFC 1035 2.3.4)" {
    // 3×63 + 1×61 标签的线格式恰为 255 -> 合法；末标签改成 62 则为 256 -> 拒绝。
    // 与 Builder.validateName 同一边界，保证「能解析的名字一定能重新构造」。
    const S = struct {
        fn build(packet: []u8, last: u8) []const u8 {
            @memset(packet[0..12], 0);
            var pos: usize = 12;
            for (0..3) |_| {
                packet[pos] = 63;
                @memset(packet[pos + 1 ..][0..63], 'a');
                pos += 64;
            }
            packet[pos] = last;
            @memset(packet[pos + 1 ..][0..last], 'b');
            pos += 1 + last;
            packet[pos] = 0;
            pos += 1;
            mem.writeInt(u16, packet[pos..][0..2], 1, .big); // A
            mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big); // IN
            return packet[0 .. pos + 4];
        }
    };

    var ok_buf: [512]u8 = undefined;
    const ok = S.build(&ok_buf, 61);
    var ok_parser = MessageParser.init(ok);
    const q = (try ok_parser.nextQuestion()).?;
    try std.testing.expectEqual(@as(usize, 12 + 255), q.qname_end_pos);

    var bad_buf: [512]u8 = undefined;
    var bad_parser = MessageParser.init(S.build(&bad_buf, 62));
    try std.testing.expectError(error.NameTooLong, bad_parser.nextQuestion());
}

test "ResourceRecord.effectiveTtl keeps OPT TTL intact (RFC 6891 6.1.3)" {
    // OPT 的 TTL 是 扩展RCODE(8)+版本(8)+flags(16)：扩展 RCODE=128 时最高位置位，
    // 套用 RFC 2181 会把 DO/版本/扩展 RCODE 一起清零。
    const ttl: u32 = (@as(u32, 128) << 24) | (@as(u32, 0) << 16) | 0x8000; // DO=1
    const opt = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .OPT,
        .class = 1232,
        .ttl = ttl,
        .rdlength = 0,
        .rdata = &[_]u8{},
        .rdata_offset = 0,
    };
    try std.testing.expectEqual(ttl, opt.effectiveTtl());
    try std.testing.expect(opt.effectiveTtl() & 0x8000 != 0); // DO 仍在
    try std.testing.expectEqual(@as(u8, 128), @as(u8, @truncate(opt.effectiveTtl() >> 24)));
}

test "MessageParser counted question iterator" {
    var packet: [64]u8 = undefined;

    mem.writeInt(u16, packet[0..2], 1, .big);
    mem.writeInt(u16, packet[2..4], 0x0100, .big);
    mem.writeInt(u16, packet[4..6], 1, .big);
    @memset(packet[6..12], 0);

    var pos: usize = 12;
    const name = "\x07example\x03com\x00";
    @memcpy(packet[pos..][0..name.len], name);
    pos += name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    pos += 2;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    pos += 2;

    var parser = MessageParser.init(packet[0..pos]);
    var questions = parser.questions(1);

    const q = (try questions.next()).?;
    try std.testing.expectEqual(Type.A, q.qtype);
    try std.testing.expect((try questions.next()) == null);
}

test "MessageParser counted iterator detects truncated packet" {
    var parser = MessageParser.init(&[_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 });
    var questions = parser.questions(1);

    try std.testing.expectError(error.PacketTooShort, questions.next());
}

test "MessageParser skipQuestions advances to answer section" {
    var packet: [128]u8 = undefined;
    @memset(packet[0..12], 0);

    mem.writeInt(u16, packet[4..6], 1, .big);
    mem.writeInt(u16, packet[6..8], 1, .big);

    var pos: usize = 12;
    const qname = "\x07example\x03com\x00";
    @memcpy(packet[pos..][0..qname.len], qname);
    pos += qname.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    pos += 2;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    pos += 2;

    const rr_name = "\x03www\x07example\x03com\x00";
    @memcpy(packet[pos..][0..rr_name.len], rr_name);
    pos += rr_name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 60, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 4, .big);
    pos += 10;
    @memcpy(packet[pos..][0..4], &[_]u8{ 127, 0, 0, 1 });
    pos += 4;

    var parser = MessageParser.init(packet[0..pos]);
    try parser.skipQuestions(1);

    const rr = (try parser.nextRR()).?;
    try std.testing.expectEqual(Type.A, rr.rtype);
    try std.testing.expectEqual(@as(u32, 60), rr.ttl);
}

test "MessageParser skipResourceRecords consumes exact count" {
    var packet: [128]u8 = undefined;
    @memset(packet[0..12], 0);

    var pos: usize = 12;
    const rr_name = "\x03com\x00";

    inline for (0..2) |_| {
        @memcpy(packet[pos..][0..rr_name.len], rr_name);
        pos += rr_name.len;
        mem.writeInt(u16, packet[pos..][0..2], 1, .big);
        mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big);
        mem.writeInt(u32, packet[pos + 4 ..][0..4], 1, .big);
        mem.writeInt(u16, packet[pos + 8 ..][0..2], 4, .big);
        pos += 10;
        @memcpy(packet[pos..][0..4], &[_]u8{ 1, 1, 1, 1 });
        pos += 4;
    }

    var parser = MessageParser.init(packet[0..pos]);
    try parser.skipResourceRecords(2);
    try std.testing.expect((try parser.nextRR()) == null);
}

test "MessageParser skipQuestions reports truncated packet" {
    var parser = MessageParser.init(&[_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 });
    try std.testing.expectError(error.PacketTooShort, parser.skipQuestions(1));
}

test "MessageParser findOptRecord scans without consuming parser state" {
    var packet: [128]u8 = undefined;
    @memset(packet[0..12], 0);

    var pos: usize = 12;
    const a_name = "\x03com\x00";
    @memcpy(packet[pos..][0..a_name.len], a_name);
    pos += a_name.len;
    mem.writeInt(u16, packet[pos..][0..2], 1, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 1, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 4, .big);
    pos += 10;
    @memcpy(packet[pos..][0..4], &[_]u8{ 127, 0, 0, 1 });
    pos += 4;

    packet[pos] = 0;
    pos += 1;
    mem.writeInt(u16, packet[pos..][0..2], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1232, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 0, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 11, .big);
    pos += 10;
    mem.writeInt(u16, packet[pos..][0..2], 8, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 7, .big);
    mem.writeInt(u16, packet[pos + 4 ..][0..2], 1, .big);
    packet[pos + 6] = 24;
    packet[pos + 7] = 0;
    @memcpy(packet[pos + 8 ..][0..3], &[_]u8{ 192, 0, 2 });
    pos += 11;

    var parser = MessageParser.init(packet[0..pos]);
    const initial_pos = parser.pos;

    const opt = (try parser.findOptRecord(2)).?;

    try std.testing.expectEqual(@as(usize, initial_pos), parser.pos);
    try std.testing.expectEqual(Type.OPT, opt.rtype);
    try std.testing.expectEqual(@as(u16, 1232), opt.class);
}

test "MessageParser findEdns returns OPT and ECS in one scan" {
    var packet: [64]u8 = undefined;
    @memset(packet[0..12], 0);

    var pos: usize = 12;
    packet[pos] = 0;
    pos += 1;
    mem.writeInt(u16, packet[pos..][0..2], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1232, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 0, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 11, .big);
    pos += 10;
    mem.writeInt(u16, packet[pos..][0..2], 8, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 7, .big);
    mem.writeInt(u16, packet[pos + 4 ..][0..2], 1, .big);
    packet[pos + 6] = 24;
    packet[pos + 7] = 0;
    @memcpy(packet[pos + 8 ..][0..3], &[_]u8{ 192, 0, 2 });
    pos += 11;

    const parser = MessageParser.init(packet[0..pos]);
    const edns = (try parser.findEdns(1)).?;

    try std.testing.expectEqual(Type.OPT, edns.opt.rtype);
    try std.testing.expectEqual(@as(u16, 1232), edns.opt.class);
    try std.testing.expectEqual(@as(u16, 1), edns.ecs.?.family);
    try std.testing.expectEqual(@as(u8, 24), edns.ecs.?.source_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2 }, edns.ecs.?.address);
}

test "MessageParser findEdns returns OPT, ECS and Cookie in one scan" {
    // 单趟扫描即可满足「OPT + ECS + Cookie」的常见服务端需求，
    // 不必再叠加 findCookie 的第二次扫描。
    var packet: [96]u8 = undefined;
    @memset(&packet, 0);

    const rdata = "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02" ++ // ECS 192.0.2/24
        "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08"; // COOKIE（仅客户端）

    var pos: usize = 12;
    packet[pos] = 0; // 根 owner
    pos += 1;
    mem.writeInt(u16, packet[pos..][0..2], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1232, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 0x00008000, .big); // DO=1
    mem.writeInt(u16, packet[pos + 8 ..][0..2], @intCast(rdata.len), .big);
    pos += 10;
    @memcpy(packet[pos..][0..rdata.len], rdata);
    pos += rdata.len;

    const parser = MessageParser.init(packet[0..pos]);
    const edns = (try parser.findEdns(1)).?;
    try std.testing.expectEqual(@as(u16, 1232), edns.opt.class);
    try std.testing.expectEqual(@as(u8, 24), edns.ecs.?.source_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &edns.cookie.?.client);

    // OPT 走通用 RDATA 解析必须给出明确的分流信号。
    try std.testing.expectError(error.UseEdns, parser.parseRData(edns.opt));
}

test "MessageParser findECS extracts ECS from OPT record" {
    var packet: [64]u8 = undefined;
    @memset(packet[0..12], 0);

    var pos: usize = 12;
    packet[pos] = 0;
    pos += 1;
    mem.writeInt(u16, packet[pos..][0..2], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1232, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 0, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 11, .big);
    pos += 10;
    mem.writeInt(u16, packet[pos..][0..2], 8, .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 7, .big);
    mem.writeInt(u16, packet[pos + 4 ..][0..2], 1, .big);
    packet[pos + 6] = 24;
    packet[pos + 7] = 0;
    @memcpy(packet[pos + 8 ..][0..3], &[_]u8{ 192, 0, 2 });
    pos += 11;

    const parser = MessageParser.init(packet[0..pos]);
    const ecs = (try parser.findECS(1)).?;

    try std.testing.expectEqual(@as(u16, 1), ecs.family);
    try std.testing.expectEqual(@as(u8, 24), ecs.source_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2 }, ecs.address);
}

test "MessageParser findEdns rejects OPT with non-root owner name (RFC 6891)" {
    // OPT 记录的 owner name 必须为根（单个 0 字节）；非根须 FORMERR。
    var packet: [64]u8 = undefined;
    @memset(packet[0..12], 0);
    mem.writeInt(u16, packet[10..12], 1, .big); // arcount=1

    var pos: usize = 12;
    // 非根 owner: label 'a' + 结束符
    packet[pos] = 1;
    packet[pos + 1] = 'a';
    packet[pos + 2] = 0;
    pos += 3;
    mem.writeInt(u16, packet[pos..][0..2], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, packet[pos + 2 ..][0..2], 1232, .big);
    mem.writeInt(u32, packet[pos + 4 ..][0..4], 0, .big);
    mem.writeInt(u16, packet[pos + 8 ..][0..2], 0, .big);
    pos += 10;

    var parser = MessageParser.init(packet[0..pos]);
    try std.testing.expectError(error.MalformedName, parser.findEdns(1));
}

test "MessageParser nameEqualsAt matches compressed name" {
    var packet: [64]u8 = @splat(0);

    // 偏移 12 处放置更早出现的 "example.com\0"
    packet[12] = 7;
    @memcpy(packet[13..20], "example");
    packet[20] = 3;
    @memcpy(packet[21..24], "com");
    packet[24] = 0;
    // 偏移 32 处放置指向偏移 12 的向后压缩指针
    packet[32] = 0xC0;
    packet[33] = 0x0C;

    const parser = MessageParser.init(packet[0..34]);
    try std.testing.expect(try parser.nameEqualsAt(32, "example.com"));
    try std.testing.expect(!(try parser.nameEqualsAt(32, "example.net")));
    // 偏移 12 处若放前向指针跳到 20 则须报 MalformedName
    var bad: [32]u8 = @splat(0);
    bad[12] = 0xC0;
    bad[13] = 20;
    bad[20] = 3;
    @memcpy(bad[21..24], "com");
    const bad_parser = MessageParser.init(&bad);
    try std.testing.expectError(error.MalformedName, bad_parser.nameEqualsAt(12, "com"));
}

test "MessageParser nameEqualsAt matches root against both \".\" and \"\"" {
    // 根域名（单个 0 字节）应同时匹配 "." 与 ""，与 formatDnsName 输出 "." 保持一致。
    var packet: [16]u8 = undefined;
    @memset(packet[0..12], 0);
    packet[12] = 0; // 根

    const parser = MessageParser.init(packet[0..13]);
    try std.testing.expect(try parser.nameEqualsAt(12, "."));
    try std.testing.expect(try parser.nameEqualsAt(12, ""));
    try std.testing.expect(!(try parser.nameEqualsAt(12, "example.com")));
}

test "ResourceRecord.effectiveTtl clamps high-bit TTL to zero (RFC 2181)" {
    // RFC 2181 §8: 收到的 TTL 最高位置位时应视为 0。
    const rr_hi = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = 1,
        .ttl = 0x80000000,
        .rdlength = 0,
        .rdata = &[_]u8{},
        .rdata_offset = 0,
    };
    try std.testing.expectEqual(@as(u32, 0), rr_hi.effectiveTtl());
    try std.testing.expectEqual(@as(u32, 0x80000000), rr_hi.ttl); // 原始值保留

    const rr_ok = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = 1,
        .ttl = 3600,
        .rdlength = 0,
        .rdata = &[_]u8{},
        .rdata_offset = 0,
    };
    try std.testing.expectEqual(@as(u32, 3600), rr_ok.effectiveTtl());
}

test "MessageParser nameEqualsAt is case-insensitive (RFC 4343)" {
    // 报文里存 "ExAmPlE.CoM"，查询名 "example.com" 应匹配；反之亦然。
    // DNS 域名比较对 ASCII 大小写不敏感（RFC 1035 §2.3.3 / RFC 4343）。
    var packet: [64]u8 = undefined;
    @memset(packet[0..12], 0);
    packet[12] = 7;
    @memcpy(packet[13..20], "ExAmPlE");
    packet[20] = 3;
    @memcpy(packet[21..24], "CoM");
    packet[24] = 0;

    const parser = MessageParser.init(packet[0..25]);
    try std.testing.expect(try parser.nameEqualsAt(12, "example.com"));
    try std.testing.expect(try parser.nameEqualsAt(12, "EXAMPLE.COM"));
    try std.testing.expect(!(try parser.nameEqualsAt(12, "example.net")));
}

test "MessageParser nameEqualsAt accepts trailing dot (FQDN)" {
    // 区域文件 FQDN 按惯例带尾点；须与无尾点形式同样匹配
    // （与 Builder.canonicalizeName 一致），否则服务端快速路径会误报不匹配。
    var packet: [64]u8 = undefined;
    @memset(packet[0..12], 0);
    packet[12] = 7;
    @memcpy(packet[13..20], "example");
    packet[20] = 3;
    @memcpy(packet[21..24], "com");
    packet[24] = 0;

    const parser = MessageParser.init(packet[0..25]);
    try std.testing.expect(try parser.nameEqualsAt(12, "example.com."));
    try std.testing.expect(try parser.nameEqualsAt(12, "example.com"));
    try std.testing.expect(!(try parser.nameEqualsAt(12, "example.net.")));
}

test "MessageParser skipName rejects dangling compression pointer" {
    // 名字以单个 0xC0 指针字节结尾，缺少第二字节。skipName 不得把 pos 推过缓冲区末尾
    // 后再交给下游兜底；应在指针处直接报 PacketTooShort（与 NameCursor.next 的守卫一致）。
    var packet: [17]u8 = undefined;
    @memset(packet[0..12], 0);
    packet[12] = 3;
    @memcpy(packet[13..16], "com");
    packet[16] = 0xC0; // 悬挂指针：缺少第二字节
    var parser = MessageParser.init(&packet);
    try std.testing.expectError(error.PacketTooShort, parser.nextQuestion());
}

test "MessageParser nameEqualsAt rejects cross-label dot spoofing and supports escaped dots" {
    // 线格式单标签 \x0bexample.com\x00 是 1 个标签 "example\.com"，绝不等于双标签 "example.com"
    var pkt: [32]u8 = @splat(0);
    pkt[12] = 11;
    @memcpy(pkt[13..24], "example.com");
    pkt[24] = 0;

    const parser = MessageParser.init(pkt[0..25]);
    try std.testing.expect(!(try parser.nameEqualsAt(12, "example.com")));
    try std.testing.expect(try parser.nameEqualsAt(12, "example\\.com"));
    try std.testing.expect(try parser.nameEqualsAt(12, "EXAMPLE\\.COM."));

    // 双标签 \x03a.b\x03com\x00 同样不得匹配三标签 "a.b.com"
    var pkt2: [32]u8 = @splat(0);
    @memcpy(pkt2[12..21], "\x03a.b\x03com\x00");
    const parser2 = MessageParser.init(pkt2[0..21]);
    try std.testing.expect(!(try parser2.nameEqualsAt(12, "a.b.com")));
    try std.testing.expect(try parser2.nameEqualsAt(12, "a\\.b.com"));

    // 根名分支同样须排空游标：首标签非空但其后跟悬挂压缩指针时，对 "." 和普通名一致报 PacketTooShort
    var dangling: [18]u8 = @splat(0);
    @memcpy(dangling[12..17], "\x03www\xc0");
    const dp = MessageParser.init(dangling[0..17]);
    try std.testing.expectError(error.PacketTooShort, dp.nameEqualsAt(12, "."));
    try std.testing.expectError(error.PacketTooShort, dp.nameEqualsAt(12, ""));
    try std.testing.expectError(error.PacketTooShort, dp.nameEqualsAt(12, "other.com"));
}

test "MessageParser rejects buffers shorter than 12-byte header or larger than 65535" {
    var short = MessageParser.init("12345");
    try std.testing.expectError(error.PacketTooShort, short.nextQuestion());
    try std.testing.expectError(error.PacketTooShort, short.nextRR());
    try std.testing.expectError(error.PacketTooShort, short.skipQuestions(0));
    try std.testing.expectError(error.PacketTooShort, short.skipResourceRecords(0));
    try std.testing.expectError(error.PacketTooShort, short.skipNonAdditionalRecords(0));
    try std.testing.expectError(error.PacketTooShort, short.findOptRecord(0));
    try std.testing.expectError(error.PacketTooShort, short.findECS(0));
    try std.testing.expectError(error.PacketTooShort, short.findCookie(0));
    try std.testing.expectError(error.PacketTooShort, short.expectEnd());
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.PacketTooShort, short.formatNameAt(0, &out));
    try std.testing.expectError(error.PacketTooShort, short.nameEqualsAt(0, "a"));

    const huge = try std.testing.allocator.alloc(u8, 65536);
    defer std.testing.allocator.free(huge);
    @memset(huge, 0);
    var big = MessageParser.init(huge);
    try std.testing.expectError(error.MessageTooLong, big.nextQuestion());
    try std.testing.expectError(error.MessageTooLong, big.nextRR());
    try std.testing.expectError(error.MessageTooLong, big.expectEnd());
    try std.testing.expectError(error.MessageTooLong, big.formatNameAt(12, &out));
    try std.testing.expectError(error.MessageTooLong, big.nameEqualsAt(12, "."));
}

test "MessageParser enforces class checks, non-additional OPT rejection, and expectEnd" {
    var packet: [64]u8 = @splat(0);
    // 偏移 12: OPT 混入 Answer 区 -> skipNonAdditionalRecords 须报 MisplacedOptRecord
    packet[12] = 0;
    mem.writeInt(u16, packet[13..15], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, packet[15..17], 1232, .big);
    var p1 = MessageParser.init(packet[0..23]);
    try std.testing.expectError(error.MisplacedOptRecord, p1.skipNonAdditionalRecords(1));

    // 已分配非 IN 数据类（如 CH/HS）交由 RData.parse 按类型解析；ANY/NONE 伪类（RFC 6895 §3.2）报 InvalidClass
    @memcpy(packet[23..27], &[_]u8{ 1, 2, 3, 4 });
    const ch_a = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = @backingInt(Class.CH),
        .ttl = 60,
        .rdlength = 4,
        .rdata = packet[23..27],
        .rdata_offset = 23,
    };
    const p2 = MessageParser.init(packet[0..27]);
    const ch_rd = try p2.parseRData(ch_a);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4 }, &ch_rd.A);

    const update_empty = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = @backingInt(Class.ANY),
        .ttl = 0,
        .rdlength = 0,
        .rdata = "",
        .rdata_offset = 23,
    };
    try std.testing.expectError(error.InvalidClass, p2.parseRData(update_empty));

    const none_rr = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = @backingInt(Class.NONE),
        .ttl = 0,
        .rdlength = 0,
        .rdata = "",
        .rdata_offset = 23,
    };
    try std.testing.expectError(error.InvalidClass, p2.parseRData(none_rr));

    for ([_]u16{ 0, 0xFFFF }) |reserved_class| {
        var r_rr = none_rr;
        r_rr.class = reserved_class;
        try std.testing.expectError(error.InvalidClass, p2.parseRData(r_rr));
    }
    try std.testing.expectError(error.InvalidOffset, p2.formatNameAt(2, &packet));
    try std.testing.expectError(error.InvalidOffset, p2.nameEqualsAt(4, "."));

    // 声明 0 条记录但末尾多了残尾字节 -> expectEnd 报 TrailingBytes
    const p_trail = MessageParser.init(packet[0..14]);
    try std.testing.expectError(error.TrailingBytes, p_trail.expectEnd());
    const p_exact = MessageParser.init(packet[0..12]);
    try p_exact.expectEnd();
}

test "MessageParser parses large 48KB multi-hop chained-compression packet (>12000 pointer jumps)" {
    // 复现评审探针（48083 字节、3003 条 RR）：
    // - Question: example.com (off 12..29)
    // - 3 条 A 记录：owner 依次为 d+ptr(12) [off 29..47]、c+ptr(29) [off 47..65]、b+ptr(47) [off 65..83]
    // - 3000 条 16 字节 PTR 记录：owner 为 a+ptr(65)（展开 4 跳 -> a.b.c.d.example.com），rdata 为 ptr(12)
    const pkt = try std.testing.allocator.alloc(u8, 48083);
    defer std.testing.allocator.free(pkt);
    @memset(pkt, 0);

    mem.writeInt(u16, pkt[4..6], 1, .big); // QDCOUNT = 1
    mem.writeInt(u16, pkt[6..8], 3003, .big); // ANCOUNT = 3003

    var pos: usize = 12;
    const qname = "\x07example\x03com\x00";
    @memcpy(pkt[pos..][0..qname.len], qname);
    pos += qname.len;
    mem.writeInt(u16, pkt[pos..][0..2], @backingInt(Type.A), .big);
    mem.writeInt(u16, pkt[pos + 2 ..][0..2], 1, .big);
    pos += 4; // pos = 29

    const chain_labels = [_]struct { ch: u8, target: u16 }{
        .{ .ch = 'd', .target = 12 }, // off 29..47
        .{ .ch = 'c', .target = 29 }, // off 47..65
        .{ .ch = 'b', .target = 47 }, // off 65..83
    };
    for (chain_labels) |item| {
        pkt[pos] = 1;
        pkt[pos + 1] = item.ch;
        pkt[pos + 2] = 0xC0 | @as(u8, @intCast(item.target >> 8));
        pkt[pos + 3] = @intCast(item.target & 0xFF);
        pos += 4;
        mem.writeInt(u16, pkt[pos..][0..2], @backingInt(Type.A), .big);
        mem.writeInt(u16, pkt[pos + 2 ..][0..2], 1, .big);
        mem.writeInt(u32, pkt[pos + 4 ..][0..4], 60, .big);
        mem.writeInt(u16, pkt[pos + 8 ..][0..2], 4, .big);
        pos += 10;
        @memcpy(pkt[pos..][0..4], &[_]u8{ 192, 0, 2, 1 });
        pos += 4;
    }
    try std.testing.expectEqual(@as(usize, 83), pos);

    for (0..3000) |_| {
        pkt[pos] = 1;
        pkt[pos + 1] = 'a';
        pkt[pos + 2] = 0xC0;
        pkt[pos + 3] = 65;
        pos += 4;
        mem.writeInt(u16, pkt[pos..][0..2], @backingInt(Type.PTR), .big);
        mem.writeInt(u16, pkt[pos + 2 ..][0..2], 1, .big);
        mem.writeInt(u32, pkt[pos + 4 ..][0..4], 60, .big);
        mem.writeInt(u16, pkt[pos + 8 ..][0..2], 2, .big);
        pos += 10;
        pkt[pos] = 0xC0;
        pkt[pos + 1] = 12;
        pos += 2;
    }
    try std.testing.expectEqual(@as(usize, 48083), pos);

    var parser = MessageParser.init(pkt);
    try parser.skipQuestions(1);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("a.b.c.d.example.com", try parser.formatNameAt(83, &nbuf));

    var rrs = parser.resourceRecords(3003);
    var count: usize = 0;
    while (try rrs.next()) |rr| : (count += 1) {
        if (count == 3002) {
            const rd = try parser.parseRData(rr);
            try std.testing.expectEqualStrings("example.com", try rd.PTR.str(&nbuf));
        }
    }
    try std.testing.expectEqual(@as(usize, 3003), count);
    try parser.expectEnd();
}

test "MessageParser rolls back pos on truncated question/RR and misplaced OPT (#27)" {
    // 1. nextQuestion 在名字完整但缺少 4 字节 QTYPE/QCLASS 时回滚 pos
    var q_trunc: [16]u8 = @splat(0);
    q_trunc[12] = 0; // root
    var qp = MessageParser.init(q_trunc[0..15]); // 仅剩 2 字节（不足 4 字节）
    try std.testing.expectError(error.PacketTooShort, qp.nextQuestion());
    try std.testing.expectEqual(@as(usize, 12), qp.pos);

    // 2. nextRR 在名字完整但 RDLENGTH 越界时回滚 pos
    var rr_trunc: [24]u8 = @splat(0);
    rr_trunc[12] = 0; // root
    mem.writeInt(u16, rr_trunc[13..15], @backingInt(Type.A), .big);
    mem.writeInt(u16, rr_trunc[15..17], 1, .big);
    mem.writeInt(u16, rr_trunc[21..23], 4, .big); // 声称 4 字节但仅剩 1 字节
    var rp = MessageParser.init(rr_trunc[0..24]);
    try std.testing.expectError(error.PacketTooShort, rp.nextRR());
    try std.testing.expectEqual(@as(usize, 12), rp.pos);

    // 3. skipNonAdditionalRecords 第 2 条遇到错放 OPT 时回滚到调用前 pos
    var mis: [48]u8 = @splat(0);
    var p: usize = 12;
    mis[p] = 0;
    p += 1;
    mem.writeInt(u16, mis[p..][0..2], @backingInt(Type.A), .big);
    mem.writeInt(u16, mis[p + 2 ..][0..2], 1, .big);
    mem.writeInt(u16, mis[p + 8 ..][0..2], 4, .big);
    p += 14;
    mis[p] = 0;
    p += 1;
    mem.writeInt(u16, mis[p..][0..2], @backingInt(Type.OPT), .big);
    mem.writeInt(u16, mis[p + 2 ..][0..2], 1232, .big);
    p += 10;
    var mp = MessageParser.init(mis[0..p]);
    try std.testing.expectError(error.MisplacedOptRecord, mp.skipNonAdditionalRecords(2));
    try std.testing.expectEqual(@as(usize, 12), mp.pos);
}

test "MessageParser.parseUpdateRData supports RFC 2136 NONE/ANY while parseRData keeps rejecting them (#30)" {
    var pkt: [32]u8 = @splat(0);
    @memcpy(pkt[12..16], &[_]u8{ 192, 0, 2, 7 });
    const parser = MessageParser.init(pkt[0..16]);

    const del_a = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = @backingInt(Class.NONE),
        .ttl = 0,
        .rdlength = 4,
        .rdata = pkt[12..16],
        .rdata_offset = 12,
    };
    try std.testing.expectError(error.InvalidClass, parser.parseRData(del_a));
    const parsed_del = (try parser.parseUpdateRData(del_a)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 7 }, &parsed_del.A);

    const prereq_any = ResourceRecord{
        .name_pos = 12,
        .name_end_pos = 13,
        .rtype = .A,
        .class = @backingInt(Class.ANY),
        .ttl = 0,
        .rdlength = 0,
        .rdata = "",
        .rdata_offset = 16,
    };
    try std.testing.expectError(error.InvalidClass, parser.parseRData(prereq_any));
    try std.testing.expect((try parser.parseUpdateRData(prereq_any)) == null);

    // 报文长度边界检查与 parseRData 一致
    const short_parser = MessageParser.init("short");
    try std.testing.expectError(error.PacketTooShort, short_parser.parseUpdateRData(prereq_any));
}

test "MessageParser.nameEqualsAt streaming escape decoder handles trailing dots and invalid escapes" {
    var pkt: [64]u8 = @splat(0);
    // 偏移 12: 2 标签 "a.b" + "com"
    @memcpy(pkt[12..21], "\x03a.b\x03com\x00");
    const parser = MessageParser.init(pkt[0..21]);

    try std.testing.expect(try parser.nameEqualsAt(12, "a\\.b.com"));
    try std.testing.expect(try parser.nameEqualsAt(12, "A\\.B.COM."));
    try std.testing.expect(try parser.nameEqualsAt(12, "\\097\\.b.com."));
    try std.testing.expect(!(try parser.nameEqualsAt(12, "a\\.b.com..")));
    try std.testing.expect(!(try parser.nameEqualsAt(12, "a\\.b.\\999")));
    try std.testing.expect(!(try parser.nameEqualsAt(12, "a\\.b.com.\\999")));
}
