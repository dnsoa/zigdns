const std = @import("std");
const mem = std.mem;
const Type = @import("types.zig").Type;
const Class = @import("types.zig").Class;
const OptionCode = @import("types.zig").OptionCode;
const ECSData = @import("types.zig").ECSData;
const CookieData = @import("types.zig").CookieData;
const Error = @import("errors.zig").Error;
const Name = @import("name.zig").Name;
const NameCursor = @import("name.zig").NameCursor;
const POINTER_FLOOR = @import("name.zig").MESSAGE_POINTER_FLOOR;

fn parseECSOption(option_payload: []const u8) !ECSData {
    if (option_payload.len < 4) return error.MalformedECS;

    const family = mem.readInt(u16, option_payload[0..2], .big);
    const source_prefix = option_payload[2];
    const scope_prefix = option_payload[3];
    const address = option_payload[4..];

    // RFC 7871: 地址字节数必须恰为 ceil(source_prefix / 8)，
    // 且 source_prefix 不得超过地址族上限（IPv4=32, IPv6=128）。
    const max_prefix: u8 = switch (family) {
        1 => 32, // IPv4
        2 => 128, // IPv6
        else => return error.MalformedECS,
    };
    // RFC 7871: source 与 scope 均不得超过地址族上限。
    if (source_prefix > max_prefix or scope_prefix > max_prefix) return error.MalformedECS;
    const expected_len = (@as(usize, source_prefix) + 7) / 8;
    if (address.len != expected_len) return error.MalformedECS;
    // RFC 7871 §6: 超出 source_prefix 的地址位必须置 0；含非零位时接收方 SHOULD 返回 FORMERR。
    if (expected_len > 0) {
        const rem: u3 = @intCast(source_prefix % 8);
        if (rem != 0) {
            const host_mask = (@as(u8, 1) << @intCast(8 - @as(u4, rem))) - 1;
            if ((address[expected_len - 1] & host_mask) != 0) return error.MalformedECS;
        }
    }

    return ECSData{
        .family = family,
        .source_prefix = source_prefix,
        .scope_prefix = scope_prefix,
        .address = address,
    };
}

/// 通用 EDNS(0) 选项 TLV（RFC 6891 §6.1.2），零拷贝引用 OPT RDATA 切片。
pub const OptOption = struct {
    code: OptionCode,
    data: []const u8,
};

/// 零拷贝遍历 OPT RDATA 中的全部 EDNS 选项 TLV（含未知选项与 EDE/NSID/Padding 等）。
pub const OptOptionIterator = struct {
    raw: []const u8,
    pos: usize = 0,

    pub fn next(self: *OptOptionIterator) Error!?OptOption {
        if (self.pos >= self.raw.len) return null;
        if (self.raw.len - self.pos < 4) return error.InvalidRData;
        const code_raw = mem.readInt(u16, self.raw[self.pos..][0..2], .big);
        const len = mem.readInt(u16, self.raw[self.pos + 2 ..][0..2], .big);
        if (len > self.raw.len - self.pos - 4) return error.InvalidRData;
        const payload_start = self.pos + 4;
        self.pos = payload_start + len;
        return OptOption{
            .code = @fromBackingInt(code_raw),
            .data = self.raw[payload_start..self.pos],
        };
    }
};

/// OPT RDATA 中已识别的 EDNS 选项及完整原始 TLV 切片。
pub const OptOptions = struct {
    ecs: ?ECSData = null,
    cookie: ?CookieData = null,
    raw: []const u8 = "",

    /// 返回遍历全部原始 EDNS 选项 TLV 的迭代器。
    pub fn iterator(self: OptOptions) OptOptionIterator {
        return .{ .raw = self.raw };
    }
};

/// 单趟遍历 OPT 记录的 RDATA（RFC 6891 §6.1.2：{code(2), len(2), value} TLV 序列），
/// 解出已识别的选项。
///
/// TLV 必须**恰好平铺**整个 RDATA：即使目标选项已找到也要走完全程，选项长度越过
/// RDLENGTH 或存在残留字节一律返回 error.InvalidRData（与 PacketTooShort 半包截断区分）。
/// - 多条 COOKIE：按 RFC 7873 §5.2 / §5.3 只取第一条，忽略后续 COOKIE；
/// - 多条 ECS：本库严格策略直接返回 error.MalformedECS，避免多子网歧义（非 RFC 强制）。
pub fn parseOptOptions(rdata: []const u8) !OptOptions {
    var out = OptOptions{ .raw = rdata };
    try parseOptOptionsInto(rdata, &out.ecs, &out.cookie);
    return out;
}

pub fn parseOptOptionsInto(rdata: []const u8, out_ecs: *?ECSData, out_cookie: *?CookieData) Error!void {
    var pos: usize = 0;
    while (pos + 4 <= rdata.len) {
        const code = (@as(u16, rdata[pos]) << 8) | rdata[pos + 1];
        const len = (@as(u16, rdata[pos + 2]) << 8) | rdata[pos + 3];
        pos += 4;

        if (len > rdata.len -| pos) return error.InvalidRData;
        const payload = rdata[pos .. pos + len];
        pos += len;

        if (code == @backingInt(OptionCode.ECS)) {
            if (out_ecs.* != null) return error.MalformedECS;
            out_ecs.* = try parseECSOption(payload);
        } else if (code == @backingInt(OptionCode.COOKIE)) {
            if (out_cookie.* == null) out_cookie.* = try parseCookieOption(payload);
        }
    }
    // 残尾字节不足以构成 TLV 头 -> 畸形 OPT，不得当成"无该选项"。
    if (pos != rdata.len) return error.InvalidRData;
}

pub const OptEncodeValidation = struct {
    has_ecs: bool = false,
    has_cookie: bool = false,
};

/// 构造侧严格校验 OPT 选项 TLV（RFC 6891 §6.1.2 / RFC 7871 / RFC 7873 §4 / §5.1）：
/// 与接收端容错的 `parseOptOptions` 不同，发送端严禁在单条 OPT 中重复携带 COOKIE 或 ECS，
/// 且每一条 COOKIE / ECS 都必须通过语法与长度校验（防止夹带畸形次条 COOKIE 写上报文）。
pub fn validateOptOptionsForEncode(rdata: []const u8) Error!OptEncodeValidation {
    var out = OptEncodeValidation{};
    var pos: usize = 0;
    while (pos + 4 <= rdata.len) {
        const code = (@as(u16, rdata[pos]) << 8) | rdata[pos + 1];
        const len = (@as(u16, rdata[pos + 2]) << 8) | rdata[pos + 3];
        pos += 4;

        if (len > rdata.len -| pos) return error.InvalidRData;
        const payload = rdata[pos .. pos + len];
        pos += len;

        if (code == @backingInt(OptionCode.ECS)) {
            if (out.has_ecs) return error.MalformedECS;
            _ = try parseECSOption(payload);
            out.has_ecs = true;
        } else if (code == @backingInt(OptionCode.COOKIE)) {
            if (out.has_cookie) return error.MalformedCookie;
            _ = try parseCookieOption(payload);
            out.has_cookie = true;
        }
    }
    if (pos != rdata.len) return error.InvalidRData;
    return out;
}

/// Parses an OPT record's RDATA to find the ECS option (RFC 7871)。
/// 同时需要 Cookie 时用 `parseOptOptions`，只遍历一趟。
pub fn parseECS(rdata: []const u8) !?ECSData {
    return (try parseOptOptions(rdata)).ecs;
}

/// TXT RDATA：一个或多个 character-string（RFC 1035 §3.3.14），零拷贝。
/// `raw` 为完整 RDATA 线格式（各段 1 字节长度前缀 + 内容）。
/// parse 时已校验各段恰好平铺整个 RDATA，故迭代不会越界。
pub const TxtData = struct {
    raw: []const u8,

    pub const Iterator = struct {
        data: []const u8,
        pos: usize = 0,

        /// 返回下一段 character-string 的内容切片（不含长度前缀）；遍历结束返回 null。
        pub fn next(self: *Iterator) !?[]const u8 {
            if (self.pos >= self.data.len) return null;
            const len = self.data[self.pos];
            const start = self.pos + 1;
            if (start + len > self.data.len) return error.InvalidRData;
            self.pos = start + len;
            return self.data[start .. start + len];
        }
    };

    pub fn iterator(self: TxtData) Iterator {
        return .{ .data = self.raw };
    }
};

/// CAA RDATA（RFC 8659 §4.1）：flags(1) + tag长度(1) + tag + value。
pub const CaaData = struct {
    flags: u8, // bit 0 (0x80) = Issuer Critical
    tag: []const u8, // US-ASCII 属性名（如 "issue" / "issuewild" / "iodef"）
    value: []const u8, // 属性值（二进制）
};

/// SVCB/HTTPS RDATA（RFC 9460 §2.2）：SvcPriority(2) + TargetName + SvcParams。
/// SVCB 与 HTTPS 共享线格式。SvcParams 为按 key 升序排列的 TLV 序列，此处零拷贝保留原始字节。
/// AliasMode（`priority == 0`）解析时按 RFC 9460 §2.4.2 忽略所有 SvcParams，`params` 恒为空切片，调用方不要再读原始 TLV。
pub const SvcbData = struct {
    priority: u16, // SvcPriority；0 表示 AliasMode
    target: Name, // TargetName（RFC 9460 §2.2 不得压缩；AliasMode 下 "." 表示服务不可用，RFC 9460 §2.5.1）
    params: []const u8, // ServiceMode 原始 SvcParams（key 升序的 {key(2),len(2),value(len)} TLV）；AliasMode 恒为空

    pub const Param = struct { key: u16, value: []const u8 };

    pub const Iterator = struct {
        data: []const u8,
        pos: usize = 0,

        /// 返回下一个 SvcParam（key + value 切片）；结束返回 null，越界返回 error。
        pub fn next(self: *Iterator) !?Param {
            if (self.pos >= self.data.len) return null;
            if (self.pos + 4 > self.data.len) return error.InvalidRData;
            const key = mem.readInt(u16, self.data[self.pos..][0..2], .big);
            const len = mem.readInt(u16, self.data[self.pos + 2 ..][0..2], .big);
            const start = self.pos + 4;
            if (start + len > self.data.len) return error.InvalidRData;
            self.pos = start + len;
            return Param{ .key = key, .value = self.data[start .. start + len] };
        }
    };

    pub fn iterator(self: SvcbData) Iterator {
        return .{ .data = self.params };
    }
};

/// 校验 SvcParams 原始字节（RFC 9460 §2.2 / §2.4.3 / §7）：各 TLV 恰好平铺、SvcParamKey
/// 按数值严格递增去重，且知名键（mandatory/alpn/no-default-alpn/port/ipv4hint/ipv6hint）
/// 符合规范值格式与自洽性要求（no-default-alpn 必须伴随 alpn）。空 params 合法（如无额外参数的 ServiceMode）。
pub fn validateSvcParams(params: []const u8) !void {
    var pos: usize = 0;
    var prev_key: i32 = -1;
    var has_alpn = false;
    var mandatory_val: ?[]const u8 = null;
    while (pos < params.len) {
        if (pos + 4 > params.len) return error.InvalidRData;
        const key = mem.readInt(u16, params[pos..][0..2], .big);
        const plen = mem.readInt(u16, params[pos + 2 ..][0..2], .big);
        if (@as(i32, key) <= prev_key) return error.InvalidRData; // 严格递增 + 去重
        prev_key = key;
        pos += 4;
        if (pos + plen > params.len) return error.InvalidRData;
        const val = params[pos .. pos + plen];
        pos += plen;

        switch (key) {
            0 => { // mandatory (RFC 9460 §7 / §8): 非空 u16 列表，严格递增，禁止含 key 0
                if (val.len < 2 or (val.len & 1) != 0) return error.InvalidRData;
                var mprev: i32 = 0;
                var mpos: usize = 0;
                while (mpos < val.len) : (mpos += 2) {
                    const mkey = mem.readInt(u16, val[mpos..][0..2], .big);
                    if (@as(i32, mkey) <= mprev) return error.InvalidRData;
                    mprev = mkey;
                }
                mandatory_val = val;
            },
            1 => { // alpn (RFC 9460 §7.1.1): 1 个或多个非空 1 字节长度前缀的 ALPN ID
                if (val.len < 2) return error.InvalidRData;
                var apos: usize = 0;
                while (apos < val.len) {
                    const alen = val[apos];
                    apos += 1;
                    if (alen == 0 or apos + alen > val.len) return error.InvalidRData;
                    apos += alen;
                }
                has_alpn = true;
            },
            2 => { // no-default-alpn (RFC 9460 §7.1.1 / §2.4.3): 必须为空值，且同条记录须包含 alpn(1)
                if (val.len != 0 or !has_alpn) return error.InvalidRData;
            },
            3 => { // port (RFC 9460 §7.2): 固定 2 字节端口
                if (val.len != 2) return error.InvalidRData;
            },
            4 => { // ipv4hint (RFC 9460 §7.3): 非空且为 4 字节整数倍
                if (val.len < 4 or (val.len % 4) != 0) return error.InvalidRData;
            },
            6 => { // ipv6hint (RFC 9460 §7.3): 非空且为 16 字节整数倍
                if (val.len < 16 or (val.len % 16) != 0) return error.InvalidRData;
            },
            else => {},
        }
    }

    if (mandatory_val) |mval| {
        var mpos: usize = 0;
        var ppos: usize = 0;
        while (mpos < mval.len) : (mpos += 2) {
            const want = mem.readInt(u16, mval[mpos..][0..2], .big);
            var found = false;
            while (ppos < params.len) {
                const k = mem.readInt(u16, params[ppos..][0..2], .big);
                const l = mem.readInt(u16, params[ppos + 2 ..][0..2], .big);
                ppos += 4 + l;
                if (k == want) {
                    found = true;
                    break;
                }
                if (k > want) return error.InvalidRData;
            }
            if (!found) return error.InvalidRData;
        }
    }
}

/// 校验 NSEC/NSEC3 类型位图原始字节（RFC 4034 §4.1.2 / RFC 5155 §3.2.1）：
/// 窗口严格递增、1 ≤ blen ≤ 32、禁止全零窗口块与尾部零字节（末字节必须非零）。
/// NSEC 要求至少一个窗口块（`allow_empty = false`），NSEC3 允许空位图（`allow_empty = true`）。
pub fn validateTypeBitmap(raw: []const u8, allow_empty: bool) Error!void {
    if (raw.len == 0) {
        if (!allow_empty) return error.InvalidRData;
        return;
    }
    var hdr: usize = 0;
    var prev_window: i16 = -1;
    while (hdr < raw.len) {
        if (hdr + 2 > raw.len) return error.InvalidRData;
        const window = raw[hdr];
        const blen = raw[hdr + 1];
        if (blen < 1 or blen > 32) return error.InvalidRData;
        if (@as(i16, window) <= prev_window) return error.InvalidRData;
        prev_window = window;
        const bstart = hdr + 2;
        if (bstart + blen > raw.len) return error.InvalidRData;
        // RFC 4034 §4.1.2: 禁止无置位类型的空块，且尾部零字节必须省略 -> 末字节必非 0。
        if (raw[bstart + blen - 1] == 0) return error.InvalidRData;
        hdr = bstart + blen;
    }
}

/// NSEC/NSEC3 类型位图（RFC 4034 §4.1.2）：window块(1)+位图长度(1)+位图 的窗口序列。
/// 零拷贝保留原始字节；迭代产出所有置位的 RR 类型编号（升序）。
pub const TypeBitmap = struct {
    raw: []const u8,

    pub const Iterator = struct {
        data: []const u8,
        hdr: usize = 0, // 当前窗口头字节索引
        bit: usize = 0, // 当前窗口内下一个待检查的位偏移
        prev_window: i16 = -1, // 上一窗口块编号，用于强制严格递增

        /// 返回下一个置位的类型编号；结束返回 null，位图畸形返回 error。
        pub fn next(self: *Iterator) !?u16 {
            while (self.hdr < self.data.len) {
                if (self.hdr + 2 > self.data.len) return error.InvalidRData;
                const window = self.data[self.hdr];
                const blen = self.data[self.hdr + 1];
                if (blen < 1 or blen > 32) return error.InvalidRData;
                const bstart = self.hdr + 2;
                if (bstart + blen > self.data.len) return error.InvalidRData;
                // RFC 4034 §4.1.2 / RFC 5155 §3.2.1: 窗口严格递增，且禁止全零块与尾部零字节。
                if (self.bit == 0) {
                    if (@as(i16, window) <= self.prev_window) return error.InvalidRData;
                    if (self.data[bstart + blen - 1] == 0) return error.InvalidRData;
                    self.prev_window = window;
                }
                const total_bits = @as(usize, blen) * 8;
                while (self.bit < total_bits) {
                    const byte = self.data[bstart + self.bit / 8];
                    const set = (byte >> @intCast(7 - self.bit % 8)) & 1;
                    const cur = self.bit;
                    self.bit += 1;
                    if (set == 1) return @intCast(@as(usize, window) * 256 + cur);
                }
                self.hdr = bstart + blen;
                self.bit = 0;
            }
            return null;
        }
    };

    pub fn iterator(self: TypeBitmap) Iterator {
        return .{ .data = self.raw };
    }

    /// 位图是否包含某类型（线性扫描，适合零星查询）。
    /// 不做「present > t 提前退出」——那依赖升序假设，而畸形位图（窗口乱序）会因此
    /// 对实际存在的类型误报 false；完整迭代可让迭代器在遇到乱序窗口时报错。
    pub fn contains(self: TypeBitmap, t: u16) !bool {
        var it = self.iterator();
        while (try it.next()) |present| {
            if (present == t) return true;
        }
        return false;
    }
};

pub const HinfoData = struct { cpu: []const u8, os: []const u8 };
pub const SshfpData = struct { algorithm: u8, fp_type: u8, fingerprint: []const u8 };
pub const TlsaData = struct { usage: u8, selector: u8, matching_type: u8, cert_data: []const u8 };
pub const DnskeyData = struct { flags: u16, protocol: u8, algorithm: u8, public_key: []const u8 };
pub const DsData = struct { key_tag: u16, algorithm: u8, digest_type: u8, digest: []const u8 };
pub const RrsigData = struct {
    type_covered: u16,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer: Name, // RFC 4034 §3.1.7: 不得压缩
    signature: []const u8,
};
pub const NsecData = struct { next_domain: Name, types: TypeBitmap };
pub const Nsec3Data = struct {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: []const u8,
    next_hashed_owner: []const u8,
    types: TypeBitmap,
};
pub const Nsec3ParamData = struct { hash_algorithm: u8, flags: u8, iterations: u16, salt: []const u8 };

/// RFC 4034 附录 B：由 DNSKEY 的 RDATA 计算 key tag（用于关联 DS/RRSIG）。
/// 算法 1（RSA/MD5，附录 B.1）取公钥模数末 3 字节的前 16 位；其余算法走通用 16 位累加。
pub fn keyTag(dnskey_rdata: []const u8) u16 {
    if (dnskey_rdata.len >= 4 and dnskey_rdata[3] == 1) {
        const pubkey = dnskey_rdata[4..];
        if (pubkey.len < 4) return 0;
        return mem.readInt(u16, pubkey[pubkey.len - 3 ..][0..2], .big);
    }
    var acc: u64 = 0;
    for (dnskey_rdata, 0..) |b, i| {
        acc += if (i & 1 == 0) @as(u64, b) << 8 else @as(u64, b);
    }
    acc += (acc >> 16) & 0xFFFF;
    return @intCast(acc & 0xFFFF);
}

fn parseCookieOption(payload: []const u8) !CookieData {
    // RFC 7873 §4: OPTION-LENGTH 须为 8（仅客户端）或 16..40（8 客户端 + 8..32 服务端）。
    if (payload.len != 8 and (payload.len < 16 or payload.len > 40)) return error.MalformedCookie;
    var client: [8]u8 = undefined;
    @memcpy(&client, payload[0..8]);
    return CookieData{ .client = client, .server = payload[8..] };
}

/// 扫描 OPT 记录 RDATA，查找 COOKIE 选项（RFC 7873）。无则返回 null。
/// 同时需要 ECS 时用 `parseOptOptions`，只遍历一趟。
pub fn parseCookie(rdata: []const u8) !?CookieData {
    return (try parseOptOptions(rdata)).cookie;
}

/// RDATA 表示 (零拷贝，与线格式 Type 枚举解耦以允许 Type 包含 ANY/AXFR/TSIG 等纯查询/元类型)。
/// 域名字段为 `Name`（自包含，可跟随压缩指针）；定长/文本字段为数组或切片。
pub const RData = union(enum) {
    A: [4]u8,
    NS: Name,
    CNAME: Name,
    SOA: struct {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    PTR: Name,
    HINFO: HinfoData, // 主机信息（RFC 1035 §3.3.2 / RFC 8482）
    MX: struct { preference: u16, exchange: Name },
    TXT: TxtData, // 一个或多个 character-string（RFC 1035 §3.3.14）
    AAAA: [16]u8,
    SRV: struct { priority: u16, weight: u16, port: u16, target: Name },
    DNAME: Name, // 子树别名（RFC 6672 §2.1，不得压缩）
    SVCB: SvcbData, // 服务绑定（RFC 9460）
    HTTPS: SvcbData, // HTTPS 服务绑定（RFC 9460，与 SVCB 同格式）
    CAA: CaaData, // 证书颁发机构授权（RFC 8659）
    DS: DsData, // 委派签名者（RFC 4034）
    SSHFP: SshfpData, // SSH 公钥指纹（RFC 4255）
    RRSIG: RrsigData, // 资源记录签名（RFC 4034）
    NSEC: NsecData, // 下一安全记录（RFC 4034）
    DNSKEY: DnskeyData, // DNS 公钥（RFC 4034）
    NSEC3: Nsec3Data, // 哈希化 NSEC（RFC 5155）
    NSEC3PARAM: Nsec3ParamData, // NSEC3 参数（RFC 5155）
    TLSA: TlsaData, // DANE TLS 认证（RFC 6698）
    CDS: DsData, // 子区域 DS（RFC 7344 §3.1，与 DS 同格式）
    CDNSKEY: DnskeyData, // 子区域 DNSKEY（RFC 7344 §3.2，与 DNSKEY 同格式）

    /// 在 RDATA 内推进越过一个域名（含压缩指针），直接委托给统一的 `NameCursor`。
    /// 首个压缩指针之前的线格式字节通过 `wire_limit` 严格限制在本条 RDLENGTH 内。
    fn advanceName(msg: []const u8, base: usize, data: []const u8, pos: *usize) Error!void {
        var cur = NameCursor{
            .buffer = msg,
            .pos = base + pos.*,
            .pointer_floor = POINTER_FLOOR,
            .wire_limit = base + data.len,
            .has_wire_limit = true,
            .allow_header_start = true,
        };
        try cur.step(true, true, true);
        pos.* = cur.wire_end - base;
    }

    /// 同 advanceName，但禁止压缩指针（RFC 4034 §3.1.7/§4.1.1、RFC 6672 §2.1、RFC 9460 §2.2
    /// 规定 RRSIG signer / NSEC next_domain / DNAME target / SVCB target 不得压缩）。
    fn advanceNameNoPointer(data: []const u8, pos: *usize) Error!void {
        var cur = NameCursor{
            .buffer = data,
            .pos = pos.*,
            .wire_limit = data.len,
            .has_wire_limit = true,
            .allow_pointers = false,
        };
        try cur.step(true, false, true);
        pos.* = cur.wire_end;
    }

    /// 从完整报文中解析某条记录的 RDATA。
    /// msg: 完整 DNS 报文（用于解析内嵌域名的压缩指针）
    /// rdata_offset: RDATA 在报文中的起始绝对偏移
    /// rdlength: RDATA 长度
    /// 内嵌域名以 `Name{ .buffer = msg, .offset = 绝对偏移 }` 返回，自包含且可解压缩。
    pub fn parse(rtype: Type, msg: []const u8, rdata_offset: usize, rdlength: u16) Error!RData {
        if (rdata_offset > msg.len or rdlength > msg.len - rdata_offset) return error.PacketTooShort;
        const data = msg[rdata_offset..][0..rdlength];
        const standalone = rdata_offset < POINTER_FLOOR;
        return switch (rtype) {
            .A => {
                if (data.len != 4) return error.InvalidRData;
                var ip: [4]u8 = undefined;
                @memcpy(&ip, data[0..4]);
                return RData{ .A = ip };
            },
            .AAAA => {
                if (data.len != 16) return error.InvalidRData;
                var ip: [16]u8 = undefined;
                @memcpy(&ip, data[0..16]);
                return RData{ .AAAA = ip };
            },
            .NS, .CNAME, .PTR => {
                var pos: usize = 0;
                try advanceName(msg, rdata_offset, data, &pos);
                if (pos != data.len) return error.InvalidRData; // 名字须精确覆盖 RDATA
                const name = Name{ .buffer = msg, .offset = rdata_offset, .allow_header_start = standalone };
                return switch (rtype) {
                    .NS => RData{ .NS = name },
                    .CNAME => RData{ .CNAME = name },
                    .PTR => RData{ .PTR = name },
                    else => unreachable,
                };
            },
            .DNAME => {
                // RFC 6672 §2.1 / RFC 3597 §4: DNAME target 不得压缩，且须精确覆盖 RDATA。
                if (msg.len > 0xFFFF) return error.MessageTooLong;
                var pos: usize = 0;
                try advanceNameNoPointer(data, &pos);
                if (pos != data.len) return error.InvalidRData;
                return RData{ .DNAME = .{ .buffer = msg, .offset = rdata_offset, .allow_header_start = standalone } };
            },
            .HINFO => {
                // RFC 1035 §3.3.2 / RFC 8482: CPU <character-string> + OS <character-string>。
                if (data.len < 2) return error.InvalidRData;
                const cpu_len: usize = data[0];
                const os_pos = 1 + cpu_len;
                if (os_pos >= data.len) return error.InvalidRData;
                const os_len: usize = data[os_pos];
                if (os_pos + 1 + os_len != data.len) return error.InvalidRData;
                return RData{ .HINFO = .{
                    .cpu = data[1..os_pos],
                    .os = data[os_pos + 1 ..],
                } };
            },
            .MX => {
                if (data.len < 2) return error.InvalidRData;
                const preference = mem.readInt(u16, data[0..2], .big);
                var pos: usize = 2;
                try advanceName(msg, rdata_offset, data, &pos);
                if (pos != data.len) return error.InvalidRData; // exchange 须精确覆盖 RDATA
                return RData{ .MX = .{
                    .preference = preference,
                    .exchange = Name{ .buffer = msg, .offset = rdata_offset + 2, .allow_header_start = standalone },
                } };
            },
            .TXT => {
                // TXT: 一个或多个 character-string（RFC 1035 §3.3.14）。
                // 至少一段；各段 1 字节长度前缀 + 内容，必须恰好平铺整个 RDATA。
                if (data.len < 1) return error.InvalidRData;
                var pos: usize = 0;
                while (pos < data.len) {
                    const seg_len = data[pos];
                    pos += 1;
                    if (pos + seg_len > data.len) return error.InvalidRData;
                    pos += seg_len;
                }
                return RData{ .TXT = .{ .raw = data } };
            },
            .SOA => {
                var pos: usize = 0;
                const mname_off = rdata_offset + pos;
                try advanceName(msg, rdata_offset, data, &pos);
                const rname_off = rdata_offset + pos;
                try advanceName(msg, rdata_offset, data, &pos);
                if (data.len != pos + 20) return error.InvalidRData; // 两名 + 20 字节须精确覆盖
                const serial = mem.readInt(u32, data[pos..][0..4], .big);
                const refresh = mem.readInt(u32, data[pos + 4 ..][0..4], .big);
                const retry = mem.readInt(u32, data[pos + 8 ..][0..4], .big);
                const expire = mem.readInt(u32, data[pos + 12 ..][0..4], .big);
                const minimum = mem.readInt(u32, data[pos + 16 ..][0..4], .big);
                return RData{ .SOA = .{
                    .mname = Name{ .buffer = msg, .offset = mname_off, .allow_header_start = standalone },
                    .rname = Name{ .buffer = msg, .offset = rname_off, .allow_header_start = rname_off < POINTER_FLOOR },
                    .serial = serial,
                    .refresh = refresh,
                    .retry = retry,
                    .expire = expire,
                    .minimum = minimum,
                } };
            },
            .SRV => {
                if (data.len < 6) return error.InvalidRData;
                const priority = mem.readInt(u16, data[0..2], .big);
                const weight = mem.readInt(u16, data[2..4], .big);
                const port = mem.readInt(u16, data[4..6], .big);
                var pos: usize = 6;
                try advanceName(msg, rdata_offset, data, &pos);
                if (pos != data.len) return error.InvalidRData; // target 须精确覆盖 RDATA
                const target_off = rdata_offset + 6;
                return RData{ .SRV = .{
                    .priority = priority,
                    .weight = weight,
                    .port = port,
                    .target = Name{ .buffer = msg, .offset = target_off, .allow_header_start = target_off < POINTER_FLOOR },
                } };
            },
            .CAA => {
                // RFC 8659 §4.1 / §4.1.1: flags(1) + tag长度(1) + tag(仅限 [A-Za-z0-9]) + value。
                if (data.len < 2) return error.InvalidRData;
                const tag_len: usize = data[1];
                if (tag_len == 0) return error.InvalidRData; // RFC 8659 §4.1: tag ≥1 字节
                if (2 + tag_len > data.len) return error.InvalidRData;
                const tag = data[2 .. 2 + tag_len];
                for (tag) |c| {
                    if (!std.ascii.isAlphanumeric(c)) return error.InvalidRData;
                }
                return RData{ .CAA = .{
                    .flags = data[0],
                    .tag = tag,
                    .value = data[2 + tag_len ..],
                } };
            },
            .SVCB, .HTTPS => {
                // RFC 9460 §2.2 / §2.4.2: SvcPriority(2) + TargetName + SvcParams。
                if (msg.len > 0xFFFF) return error.MessageTooLong;
                if (data.len < 2) return error.InvalidRData;
                const priority = mem.readInt(u16, data[0..2], .big);
                var pos: usize = 2;
                try advanceNameNoPointer(data, &pos); // TargetName 不得压缩（RFC 9460 §2.2）
                const params: []const u8 = if (priority == 0) blk: {
                    // RFC 9460 §2.4.2 / §2.5.1: AliasMode 允许根目标 "."（表示服务不可用/不存在），
                    // 且接收方必须忽略任何出现的 SvcParams。
                    break :blk "";
                } else blk: {
                    // ServiceMode：校验 SvcParams（TLV 平铺、key 严格递增去重及知名键值规范，RFC 9460 §2.2 / §7）。
                    try validateSvcParams(data[pos..]);
                    break :blk data[pos..];
                };
                const svcb = SvcbData{
                    .priority = priority,
                    .target = Name{ .buffer = msg, .offset = rdata_offset + 2, .allow_header_start = standalone },
                    .params = params,
                };
                return switch (rtype) {
                    .SVCB => RData{ .SVCB = svcb },
                    .HTTPS => RData{ .HTTPS = svcb },
                    else => unreachable,
                };
            },
            .DNSKEY, .CDNSKEY => {
                // RFC 4034 §2.1.2 / RFC 7344 §3.2: CDNSKEY 与 DNSKEY 线格式一致，Protocol 必须为 3。
                if (data.len < 4 or data[2] != 3) return error.InvalidRData;
                const key = DnskeyData{
                    .flags = mem.readInt(u16, data[0..2], .big),
                    .protocol = data[2],
                    .algorithm = data[3],
                    .public_key = data[4..],
                };
                return switch (rtype) {
                    .DNSKEY => RData{ .DNSKEY = key },
                    .CDNSKEY => RData{ .CDNSKEY = key },
                    else => unreachable,
                };
            },
            .DS, .CDS => {
                // RFC 4034 §5.1 / RFC 7344 §3.1: 固定 4 字节头 + 非空 Digest（兼容 RFC 8078 删除记录 1B 0x00）。
                if (data.len < 5) return error.InvalidRData;
                const ds = DsData{
                    .key_tag = mem.readInt(u16, data[0..2], .big),
                    .algorithm = data[2],
                    .digest_type = data[3],
                    .digest = data[4..],
                };
                return switch (rtype) {
                    .DS => RData{ .DS = ds },
                    .CDS => RData{ .CDS = ds },
                    else => unreachable,
                };
            },
            .SSHFP => {
                // RFC 4255 §3.1: algorithm(1) + fp_type(1) + 非空 fingerprint。
                if (data.len < 3) return error.InvalidRData;
                return RData{ .SSHFP = .{
                    .algorithm = data[0],
                    .fp_type = data[1],
                    .fingerprint = data[2..],
                } };
            },
            .TLSA => {
                // RFC 6698 §2.1: usage(1) + selector(1) + matching_type(1) + 非空 cert_data。
                if (data.len < 4) return error.InvalidRData;
                return RData{ .TLSA = .{
                    .usage = data[0],
                    .selector = data[1],
                    .matching_type = data[2],
                    .cert_data = data[3..],
                } };
            },
            .RRSIG => {
                // 固定字段 18 字节 + signer name + 非空 signature（RFC 4034 §3.1）。
                if (msg.len > 0xFFFF) return error.MessageTooLong;
                if (data.len < 18) return error.InvalidRData;
                const labels = data[3];
                if (labels > 127) return error.InvalidRData; // 255 字节域名最多含 127 个非根标签
                var pos: usize = 18;
                try advanceNameNoPointer(data, &pos); // signer 不得压缩（RFC 4034 §3.1.7）
                if (pos >= data.len) return error.InvalidRData; // RFC 4034 §3.1.8: signature 不可为空
                return RData{ .RRSIG = .{
                    .type_covered = mem.readInt(u16, data[0..2], .big),
                    .algorithm = data[2],
                    .labels = labels,
                    .original_ttl = mem.readInt(u32, data[4..8], .big),
                    .expiration = mem.readInt(u32, data[8..12], .big),
                    .inception = mem.readInt(u32, data[12..16], .big),
                    .key_tag = mem.readInt(u16, data[16..18], .big),
                    .signer = Name{ .buffer = msg, .offset = rdata_offset + 18, .allow_header_start = standalone },
                    .signature = data[pos..],
                } };
            },
            .NSEC => {
                // next_domain name + 类型位图（RFC 4034 §4.1）。
                if (msg.len > 0xFFFF) return error.MessageTooLong;
                var pos: usize = 0;
                try advanceNameNoPointer(data, &pos); // next_domain 不得压缩（RFC 4034 §4.1.1）
                // RFC 4034 §4.1.2: NSEC 位图至少包含一个非空窗口块。
                try validateTypeBitmap(data[pos..], false);
                return RData{ .NSEC = .{
                    .next_domain = Name{ .buffer = msg, .offset = rdata_offset, .allow_header_start = standalone },
                    .types = .{ .raw = data[pos..] },
                } };
            },
            .NSEC3 => {
                // hash(1)+flags(1)+iters(2)+salt_len(1)+salt+hash_len(1)+next_hash+位图（RFC 5155 §3）。
                if (data.len < 5) return error.InvalidRData;
                const salt_len: usize = data[4];
                if (5 + salt_len + 1 > data.len) return error.InvalidRData;
                const hash_len: usize = data[5 + salt_len];
                const hash_start = 6 + salt_len;
                if (hash_len == 0 or hash_start + hash_len > data.len) return error.InvalidRData;
                // RFC 5155 §3.1.1/§3.1.7: 仅定义 SHA-1（算法 1），其哈希固定 20 字节。
                // 已知算法的非法哈希长度视为畸形；未定义算法仍须非空（RFC 5155 §3.1.6: Hash Length 取值 1..255）。
                if (data[0] == 1 and hash_len != 20) return error.InvalidRData;
                // RFC 5155 §3.2.1: NSEC3 允许空位图（空非终端），但非空时须符合窗口规范。
                try validateTypeBitmap(data[hash_start + hash_len ..], true);
                return RData{ .NSEC3 = .{
                    .hash_algorithm = data[0],
                    .flags = data[1],
                    .iterations = mem.readInt(u16, data[2..4], .big),
                    .salt = data[5 .. 5 + salt_len],
                    .next_hashed_owner = data[hash_start .. hash_start + hash_len],
                    .types = .{ .raw = data[hash_start + hash_len ..] },
                } };
            },
            .NSEC3PARAM => {
                if (data.len < 5) return error.InvalidRData;
                const salt_len: usize = data[4];
                if (5 + salt_len != data.len) return error.InvalidRData; // salt 后不得有多余字节
                return RData{ .NSEC3PARAM = .{
                    .hash_algorithm = data[0],
                    .flags = data[1],
                    .iterations = mem.readInt(u16, data[2..4], .big),
                    .salt = data[5 .. 5 + salt_len],
                } };
            },
            .OPT => return error.UseEdns, // OPT 不是普通 RR：RDATA 是 EDNS 选项 TLV，用 findEdns / Edns.fromOpt
            // RFC 3597 §3 / RFC 6895 §3.1: 未知类型透明处理仅适用于合法数据 RR 类型；
            // 保留值 0 / 65535 与 QTYPE / Meta-TYPE (128..255) 不属于数据 RR，返回 error.InvalidType。
            else => return if (rtype.isDataType()) error.UnknownType else error.InvalidType,
        };
    }

    /// 解析 RFC 2136 动态更新报文（Opcode = UPDATE）中 PREREQUISITE 与 UPDATE 分区记录的 RDATA。
    /// 与普通 `parse` 不同，本入口显式接收 `class` 并允许伪类 `CLASS.NONE(254)` 与 `CLASS.ANY(255)`
    /// （保留类 `0` / `65535` 仍返回 `error.InvalidClass`，`OPT(41)` 仍返回 `error.UseEdns`）：
    /// - 常规数据类（如 `IN`）：与 `parse` 相同，解析值相关前提（§2.4.2）或新增记录（§2.5.1）；
    /// - `CLASS.NONE` + `rdlength > 0`：按 `parse` 解析待删除单条记录的 RDATA（§2.5.4，不支持 `TYPE.ANY`）；
    /// - `CLASS.NONE` + `rdlength == 0`：RRset 不存在前提（§2.4.3）或名称未使用前提（§2.4.5，`TYPE.ANY`），返回 `null`；
    /// - `CLASS.ANY`：RRset 存在性前提（§2.4.1）、名称已使用前提（§2.4.4）、删除 RRset（§2.5.2）或删除全部记录（§2.5.3），
    ///   仅允许数据 RR 类型或 `TYPE.ANY` 且 `rdlength` 必须为 0（否则返回 `error.InvalidRData`），成功返回 `null`。
    pub fn parseUpdate(
        rtype: Type,
        class: u16,
        msg: []const u8,
        rdata_offset: usize,
        rdlength: u16,
    ) Error!?RData {
        if (rdata_offset > msg.len or rdlength > msg.len - rdata_offset) return error.PacketTooShort;
        if (rtype == .OPT) return error.UseEdns;
        if (Class.isDataClass(class)) {
            return try parse(rtype, msg, rdata_offset, rdlength);
        }
        if (class == @backingInt(Class.ANY)) {
            if (!rtype.isDataType() and rtype != .ANY) return error.InvalidType;
            if (rdlength != 0) return error.InvalidRData;
            return null;
        }
        if (class == @backingInt(Class.NONE)) {
            if (!rtype.isDataType() and rtype != .ANY) return error.InvalidType;
            if (rdlength == 0) return null;
            if (rtype == .ANY) return error.InvalidRData;
            return try parse(rtype, msg, rdata_offset, rdlength);
        }
        return error.InvalidClass;
    }
};

test "keyTag computes RFC 4034 Appendix B tag" {
    // rdata = flags(0x0100) proto(3) alg(8) pubkey("ABCD")；手工核算 = 0x888E。
    const rdata = "\x01\x00\x03\x08ABCD";
    try std.testing.expectEqual(@as(u16, 0x888E), keyTag(rdata));
}

test "TypeBitmap rejects non-increasing window order (RFC 4034 4.1.2)" {
    // window 1 (type 256) 然后 window 0 (type 1)：窗口非递增，畸形位图。
    // 迭代器必须报错，否则 contains 的升序提前退出会漏判已存在的类型。
    const bm = TypeBitmap{ .raw = "\x01\x01\x80\x00\x01\x40" };
    var it = bm.iterator();
    try std.testing.expectEqual(@as(u16, 256), (try it.next()).?); // window 1
    try std.testing.expectError(error.InvalidRData, it.next()); // window 0 < 1 -> 报错
    // contains 不得因升序假设而对已存在类型误报 false
    try std.testing.expectError(error.InvalidRData, bm.contains(1));
}

test "TypeBitmap.contains finds present and rejects absent types" {
    // window 0: A(1), MX(15), RRSIG(46), NSEC(47)
    const bm = TypeBitmap{ .raw = "\x00\x06\x40\x01\x00\x00\x00\x03" };
    try std.testing.expect(try bm.contains(1));
    try std.testing.expect(try bm.contains(47));
    try std.testing.expect(!(try bm.contains(2)));
    try std.testing.expect(!(try bm.contains(48)));
}

test "RData parse DNSKEY record (RFC 4034)" {
    // flags=256, protocol=3, algorithm=8(RSASHA256), public_key="ABCD"
    const rdata = "\x01\x00\x03\x08ABCD";
    const rd = try RData.parse(.DNSKEY, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u16, 256), rd.DNSKEY.flags);
    try std.testing.expectEqual(@as(u8, 3), rd.DNSKEY.protocol);
    try std.testing.expectEqual(@as(u8, 8), rd.DNSKEY.algorithm);
    try std.testing.expectEqualStrings("ABCD", rd.DNSKEY.public_key);
}

test "RData parse DS record (RFC 4034)" {
    // key_tag=0x3039, algorithm=8, digest_type=2, digest=4 bytes
    const rdata = "\x30\x39\x08\x02\xde\xad\xbe\xef";
    const rd = try RData.parse(.DS, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u16, 0x3039), rd.DS.key_tag);
    try std.testing.expectEqual(@as(u8, 8), rd.DS.algorithm);
    try std.testing.expectEqual(@as(u8, 2), rd.DS.digest_type);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad, 0xbe, 0xef }, rd.DS.digest);
}

test "RData parse NSEC3PARAM record (RFC 5155)" {
    // hash=1, flags=0, iterations=10, salt_len=4, salt=aabbccdd
    const rdata = "\x01\x00\x00\x0a\x04\xaa\xbb\xcc\xdd";
    const rd = try RData.parse(.NSEC3PARAM, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u8, 1), rd.NSEC3PARAM.hash_algorithm);
    try std.testing.expectEqual(@as(u16, 10), rd.NSEC3PARAM.iterations);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd }, rd.NSEC3PARAM.salt);
}

test "RData parse RRSIG record (RFC 4034)" {
    const hdr: [12]u8 = @splat(0);
    const rdata = "\x00\x01" ++ // type_covered=A
        "\x08" ++ // algorithm
        "\x02" ++ // labels
        "\x00\x00\x0e\x10" ++ // original_ttl=3600
        "\x5f\x00\x00\x00" ++ // expiration
        "\x5e\x00\x00\x00" ++ // inception
        "\x30\x39" ++ // key_tag=0x3039
        "\x07example\x03com\x00" ++ // signer (uncompressed)
        "SIG!"; // signature
    const msg = hdr ++ rdata;
    const rd = try RData.parse(.RRSIG, msg, 12, rdata.len);
    try std.testing.expectEqual(@as(u16, 1), rd.RRSIG.type_covered);
    try std.testing.expectEqual(@as(u8, 8), rd.RRSIG.algorithm);
    try std.testing.expectEqual(@as(u8, 2), rd.RRSIG.labels);
    try std.testing.expectEqual(@as(u32, 3600), rd.RRSIG.original_ttl);
    try std.testing.expectEqual(@as(u32, 0x5f000000), rd.RRSIG.expiration);
    try std.testing.expectEqual(@as(u32, 0x5e000000), rd.RRSIG.inception);
    try std.testing.expectEqual(@as(u16, 0x3039), rd.RRSIG.key_tag);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("example.com", try rd.RRSIG.signer.str(&nbuf));
    try std.testing.expectEqualStrings("SIG!", rd.RRSIG.signature);
}

test "RData parse NSEC record with type bitmap (RFC 4034)" {
    const hdr: [12]u8 = @splat(0);
    const rdata = "\x01a\x07example\x03com\x00" ++ // next_domain
        "\x00\x06\x40\x01\x00\x00\x00\x03"; // window 0: A(1), MX(15), RRSIG(46), NSEC(47)
    const msg = hdr ++ rdata;
    const rd = try RData.parse(.NSEC, msg, 12, rdata.len);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("a.example.com", try rd.NSEC.next_domain.str(&nbuf));
    var it = rd.NSEC.types.iterator();
    try std.testing.expectEqual(@as(u16, 1), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 15), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 46), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 47), (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "RData parse NSEC3 record (RFC 5155)" {
    const rdata = "\x01\x01\x00\x0a\x04\xaa\xbb\xcc\xdd" ++ // hash,flags,iters,salt
        "\x14\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14" ++ // hash_len=20 (SHA-1), next_hashed_owner
        "\x00\x02\x40\x01"; // types: A(1), MX(15)
    const rd = try RData.parse(.NSEC3, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u8, 1), rd.NSEC3.hash_algorithm);
    try std.testing.expectEqual(@as(u8, 1), rd.NSEC3.flags);
    try std.testing.expectEqual(@as(u16, 10), rd.NSEC3.iterations);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd }, rd.NSEC3.salt);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 }, rd.NSEC3.next_hashed_owner);
    var it = rd.NSEC3.types.iterator();
    try std.testing.expectEqual(@as(u16, 1), (try it.next()).?);
    try std.testing.expectEqual(@as(u16, 15), (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "RData parse NSEC3 rejects non-20-byte hash for SHA-1 (RFC 5155)" {
    // SHA-1（算法 1）哈希固定 20 字节；此处给 5 字节须报错。
    const rdata = "\x01\x01\x00\x0a\x04\xaa\xbb\xcc\xdd" ++ "\x05\x01\x02\x03\x04\x05" ++ "\x00\x00";
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC3, rdata, 0, rdata.len));
}

test "RData rejects compressed names where RFC forbids compression" {
    // RRSIG signer (RFC 4034 §3.1.7), NSEC next_domain (§4.1.1),
    // SVCB/HTTPS target (RFC 9460 §2.2) 均不得压缩；压缩指针须报 MalformedName。
    const rrsig = "\x00\x01\x08\x02\x00\x00\x0e\x10\x5f\x00\x00\x00\x5e\x00\x00\x00\x30\x39" ++ "\xc0\x00" ++ "SIG!";
    try std.testing.expectError(error.MalformedName, RData.parse(.RRSIG, rrsig, 0, rrsig.len));
    const nsec = "\xc0\x00" ++ "\x00\x01\x40";
    try std.testing.expectError(error.MalformedName, RData.parse(.NSEC, nsec, 0, nsec.len));
    const svcb = "\x00\x01" ++ "\xc0\x00";
    try std.testing.expectError(error.MalformedName, RData.parse(.SVCB, svcb, 0, svcb.len));
}

test "RData parse RRSIG rejects truncated fixed fields" {
    const rdata = "\x00\x01\x08\x02"; // 只有 4 字节，不足 18
    try std.testing.expectError(error.InvalidRData, RData.parse(.RRSIG, rdata, 0, rdata.len));
}

test "RData parse NSEC3 rejects salt overrunning rdata" {
    const rdata = "\x01\x01\x00\x0a\x20\xaa"; // salt_len=32 但其后仅 1 字节
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC3, rdata, 0, rdata.len));
}

test "RData parse CAA record (RFC 8659)" {
    // flags=0, tag="issue", value="ca.example.net"
    const rdata = "\x00\x05issue" ++ "ca.example.net";
    const rd = try RData.parse(.CAA, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u8, 0), rd.CAA.flags);
    try std.testing.expectEqualStrings("issue", rd.CAA.tag);
    try std.testing.expectEqualStrings("ca.example.net", rd.CAA.value);
}

test "RData parse CAA record with critical flag set" {
    // flags=0x80 (Issuer Critical), tag="iodef", value="mailto:sec@example.com"
    const rdata = "\x80\x05iodef" ++ "mailto:sec@example.com";
    const rd = try RData.parse(.CAA, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u8, 0x80), rd.CAA.flags);
    try std.testing.expectEqualStrings("iodef", rd.CAA.tag);
    try std.testing.expectEqualStrings("mailto:sec@example.com", rd.CAA.value);
}

test "RData parse CAA rejects tag length overrunning rdata" {
    // tag_len=10 但其后不足 10 字节。
    const rdata = "\x00\x0aabc";
    try std.testing.expectError(error.InvalidRData, RData.parse(.CAA, rdata, 0, rdata.len));
}

test "RData parse CAA rejects zero-length tag (RFC 8659)" {
    // tag_len=0：RFC 8659 §4.1 要求 tag 至少 1 字节。
    const rdata = "\x00\x00val";
    try std.testing.expectError(error.InvalidRData, RData.parse(.CAA, rdata, 0, rdata.len));
}

test "RData parse CAA allows empty value" {
    const rdata = "\x00\x05issue";
    const rd = try RData.parse(.CAA, rdata, 0, rdata.len);
    try std.testing.expectEqualStrings("issue", rd.CAA.tag);
    try std.testing.expectEqualStrings("", rd.CAA.value);
}

test "RData parse HTTPS record with SvcParams (RFC 9460)" {
    // priority=1, target="svc.example.net", 一个 SvcParam key=3(port) value={0x01,0xBB}=443
    const hdr: [12]u8 = @splat(0);
    const rdata = "\x00\x01" ++ // priority
        "\x03svc\x07example\x03net\x00" ++ // target (uncompressed)
        "\x00\x03\x00\x02\x01\xBB"; // key=3, len=2, value=443
    const msg = hdr ++ rdata;
    const rd = try RData.parse(.HTTPS, msg, 12, rdata.len);
    try std.testing.expectEqual(@as(u16, 1), rd.HTTPS.priority);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("svc.example.net", try rd.HTTPS.target.str(&nbuf));
    var it = rd.HTTPS.iterator();
    const p = (try it.next()).?;
    try std.testing.expectEqual(@as(u16, 3), p.key);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0xBB }, p.value);
    try std.testing.expect((try it.next()) == null);
}

test "RData parse SVCB AliasMode (priority 0, no params)" {
    const rdata = "\x00\x00" ++ "\x03svc\x07example\x03net\x00";
    const rd = try RData.parse(.SVCB, rdata, 0, rdata.len);
    try std.testing.expectEqual(@as(u16, 0), rd.SVCB.priority);
    var it = rd.SVCB.iterator();
    try std.testing.expect((try it.next()) == null);
}

test "RData parse SVCB rejects SvcParam overrunning rdata" {
    // param 声称 value 长 10 字节但其后不足。
    const rdata = "\x00\x01" ++ "\x00" ++ "\x00\x01\x00\x0aab";
    try std.testing.expectError(error.InvalidRData, RData.parse(.SVCB, rdata, 0, rdata.len));
}

test "RData parse A record" {
    const ip = [_]u8{ 192, 0, 2, 1 };
    const rdata = try RData.parse(.A, &ip, 0, 4);
    try std.testing.expectEqualSlices(u8, &ip, &rdata.A);
}

test "RData rejects trailing data past name-terminated RDATA" {
    // RDLENGTH 必须精确覆盖内容；名字之后的多余字节属畸形（报文走私向量）。
    // CNAME: 根名(1) + 2 字节垃圾
    try std.testing.expectError(error.InvalidRData, RData.parse(.CNAME, "\x00\xde\xad", 0, 3));
    // MX: preference(2) + 根名(1) + 1 字节垃圾
    try std.testing.expectError(error.InvalidRData, RData.parse(.MX, "\x00\x0a\x00\xff", 0, 4));
    // SRV: prio/weight/port(6) + 根名(1) + 1 字节垃圾
    try std.testing.expectError(error.InvalidRData, RData.parse(.SRV, "\x00\x0a\x00\x14\x13\xc4\x00\xff", 0, 8));
    // NSEC3PARAM: hash/flags/iters(4) + salt_len=0 + 1 字节垃圾
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC3PARAM, "\x01\x00\x00\x0a\x00\xff", 0, 6));
}

test "RData parse MX record resolves exchange name" {
    var msg: [32]u8 = @splat(0);
    var data = msg[12..32];
    mem.writeInt(u16, data[0..2], 10, .big); // preference
    // mail.example.com (未压缩，以 0 结尾)
    data[2] = 4;
    @memcpy(data[3..7], "mail");
    data[7] = 7;
    @memcpy(data[8..15], "example");
    data[15] = 3;
    @memcpy(data[16..19], "com");
    data[19] = 0;

    const rdata = try RData.parse(.MX, &msg, 12, 20);
    try std.testing.expectEqual(@as(u16, 10), rdata.MX.preference);
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("mail.example.com", try rdata.MX.exchange.str(&buf));
}

test "RData parse TXT single character-string" {
    var txt: [14]u8 = undefined;
    txt[0] = 12; // 长度前缀
    @memcpy(txt[1..13], "hello world!");
    const rdata = try RData.parse(.TXT, txt[0..13], 0, 13);
    var it = rdata.TXT.iterator();
    try std.testing.expectEqualStrings("hello world!", (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "RData parse TXT multiple character-strings (RFC 1035 3.3.14)" {
    // 两段字符串: "foo" + "barbaz"，均带 1 字节长度前缀。
    // 旧实现只返回第一段，丢弃 "barbaz"。
    const txt = "\x03foo\x06barbaz";
    const rdata = try RData.parse(.TXT, txt, 0, txt.len);
    var it = rdata.TXT.iterator();
    try std.testing.expectEqualStrings("foo", (try it.next()).?);
    try std.testing.expectEqualStrings("barbaz", (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "RData parse TXT rejects segment overrunning rdata" {
    // 长度前缀声称 10 字节，但只剩 2 字节。
    const txt = "\x0aab";
    try std.testing.expectError(error.InvalidRData, RData.parse(.TXT, txt, 0, txt.len));
}

test "RData parse TXT empty character-string is valid" {
    // 单个零长字符串是合法的 TXT（rdlength=1）。
    const txt = "\x00";
    const rdata = try RData.parse(.TXT, txt, 0, txt.len);
    var it = rdata.TXT.iterator();
    try std.testing.expectEqualStrings("", (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
}

test "parseCookie parses client-only cookie (RFC 7873)" {
    // OPT rdata: code=10, len=8, 8 字节 client cookie
    const rdata = "\x00\x0a\x00\x08" ++ "\x01\x02\x03\x04\x05\x06\x07\x08";
    const c = (try parseCookie(rdata)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &c.client);
    try std.testing.expectEqual(@as(usize, 0), c.server.len);
}

test "parseCookie parses client+server cookie" {
    // code=10, len=16, client(8) + server(8)
    const rdata = "\x00\x0a\x00\x10" ++ "\x01\x02\x03\x04\x05\x06\x07\x08" ++ "\xaa\xbb\xcc\xdd\xee\xff\x11\x22";
    const c = (try parseCookie(rdata)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &c.client);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 }, c.server);
}

test "parseCookie rejects invalid cookie length" {
    // len=9：既非 8 也不在 16..40 -> 非法
    const rdata = "\x00\x0a\x00\x09" ++ "\x01\x02\x03\x04\x05\x06\x07\x08\x09";
    try std.testing.expectError(error.MalformedCookie, parseCookie(rdata));
}

test "parseECS rejects trailing garbage after a valid ECS option" {
    // RFC 6891 §6.1.2: OPT RDATA 是恰好平铺的 TLV 序列。找到 ECS 就返回会放过
    // 后面的残尾字节，形成选项夹带 / FORMERR 判定不一致的窗口。
    const ecs = "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02";
    try std.testing.expectError(error.InvalidRData, parseECS(ecs ++ "\xff\xff"));
    // COOKIE 在前的慢路径与 ECS 在前的快路径必须同规则。
    const cookie = "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    try std.testing.expectError(error.InvalidRData, parseCookie(cookie ++ "\xff\xff"));
    // 残尾后面跟的若是畸形 TLV（长度越过 OPT RDLENGTH）统一归类为 InvalidRData。
    try std.testing.expectError(error.InvalidRData, parseECS(ecs ++ "\x00\x0b\x00\x10\x01"));
}

test "parseECS still returns ECS when a well-formed option follows" {
    // 严格的尾部检查不得误伤「ECS 后面跟另一个合法选项」这种正常报文。
    const rdata = "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02" ++
        "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    const ecs = (try parseECS(rdata)).?;
    try std.testing.expectEqual(@as(u8, 24), ecs.source_prefix);
    const cookie = (try parseCookie(rdata)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &cookie.client);
}

test "parseOptOptions yields ECS and Cookie in a single walk" {
    const rdata = "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08" ++
        "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02";
    const opts = try parseOptOptions(rdata);
    try std.testing.expectEqual(@as(u16, 1), opts.ecs.?.family);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &opts.cookie.?.client);
    // 无选项的空 RDATA 合法。
    const empty = try parseOptOptions("");
    try std.testing.expect(empty.ecs == null and empty.cookie == null);
}

test "RData.parse on OPT returns a dedicated error (RFC 6891)" {
    // 泛化的「遍历附加区每条 RR」循环需要一个明确信号分流到 EDNS 路径，
    // 而不是与真正畸形的 RDATA 共用 InvalidRData。
    try std.testing.expectError(error.UseEdns, RData.parse(.OPT, "", 0, 0));
}

test "parseECS rejects trailing bytes that don't form a TLV" {
    // 一个完整的非 ECS 选项 (COOKIE code=10,len=8) + 2 字节残尾 -> 畸形，不得当成"无 ECS"。
    const rdata = "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08" ++ "\xff\xff";
    try std.testing.expectError(error.InvalidRData, parseECS(rdata));
}

test "parseCookie rejects trailing bytes that don't form a TLV" {
    // 一个完整的 ECS 选项 + 2 字节残尾 -> 畸形，不得当成"无 COOKIE"。
    const rdata = "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02" ++ "\xff\xff";
    try std.testing.expectError(error.InvalidRData, parseCookie(rdata));
}

test "RData parse SVCB rejects out-of-order SvcParam keys (RFC 9460)" {
    // priority + 根 target + key=3 然后 key=1（递减，违反严格递增）
    const rdata = "\x00\x01" ++ "\x00" ++ "\x00\x03\x00\x00" ++ "\x00\x01\x00\x00";
    try std.testing.expectError(error.InvalidRData, RData.parse(.SVCB, rdata, 0, rdata.len));
}

test "RData parse SVCB rejects duplicate SvcParam keys" {
    const rdata = "\x00\x01" ++ "\x00" ++ "\x00\x01\x00\x00" ++ "\x00\x01\x00\x00";
    try std.testing.expectError(error.InvalidRData, RData.parse(.SVCB, rdata, 0, rdata.len));
}

test "parseCookie returns null when no cookie option present" {
    // 只有 ECS 选项，无 cookie
    const rdata = "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02";
    try std.testing.expect((try parseCookie(rdata)) == null);
}

test "parseECS rejects truncated option payload" {
    const rdata = [_]u8{
        0x00, 0x08,
        0x00, 0x08,
        0x00, 0x01,
        0x18,
    };

    try std.testing.expectError(error.InvalidRData, parseECS(&rdata));
}

test "parseECS rejects address length mismatch" {
    // IPv4, prefix=24 需 3 字节地址，但只给 2 字节
    const rdata = [_]u8{ 0x00, 0x08, 0x00, 0x06, 0x00, 0x01, 0x18, 0x00, 192, 0 };
    try std.testing.expectError(error.MalformedECS, parseECS(&rdata));
}

test "parseECS rejects scope_prefix exceeding family max (RFC 7871)" {
    // IPv4, source=24 (3 字节地址), scope=200 (>32) -> 非法
    const rdata = [_]u8{ 0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 0x18, 0xc8, 0xc0, 0x00, 0x02 };
    try std.testing.expectError(error.MalformedECS, parseECS(&rdata));
}

test "parseECS rejects prefix exceeding family max" {
    // IPv4 但 prefix=33 (>32)
    const rdata = [_]u8{ 0x00, 0x08, 0x00, 0x09, 0x00, 0x01, 0x21, 0x00, 1, 2, 3, 4, 5 };
    try std.testing.expectError(error.MalformedECS, parseECS(&rdata));
}

test "parseECS rejects unknown family" {
    const rdata = [_]u8{ 0x00, 0x08, 0x00, 0x04, 0x00, 0x09, 0x00, 0x00 };
    try std.testing.expectError(error.MalformedECS, parseECS(&rdata));
}

test "parseECS accepts valid IPv6 subnet" {
    // family=2, prefix=32 -> 4 字节地址
    const rdata = [_]u8{ 0x00, 0x08, 0x00, 0x08, 0x00, 0x02, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8 };
    const ecs = (try parseECS(&rdata)).?;
    try std.testing.expectEqual(@as(u16, 2), ecs.family);
    try std.testing.expectEqual(@as(u8, 32), ecs.source_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x20, 0x01, 0x0d, 0xb8 }, ecs.address);
}

test "parseECS fast path parses first option" {
    const rdata = [_]u8{
        0x00, 0x08,
        0x00, 0x07,
        0x00, 0x01,
        0x18, 0x00,
        192,  0,
        2,
    };

    const ecs = (try parseECS(&rdata)).?;
    try std.testing.expectEqual(@as(u16, 1), ecs.family);
    try std.testing.expectEqual(@as(u8, 24), ecs.source_prefix);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2 }, ecs.address);
}

test "RData CNAME resolves compression pointer against full message" {
    var msg: [64]u8 = undefined;
    @memset(&msg, 0);
    // "example.com\0" 位于偏移 12（header 之后——真实报文里名字不会更靠前）
    msg[12] = 7;
    @memcpy(msg[13..20], "example");
    msg[20] = 3;
    @memcpy(msg[21..24], "com");
    msg[24] = 0;
    // CNAME RDATA 位于偏移 28: "www" + 指向偏移 12 的压缩指针，rdlength=6
    msg[28] = 3;
    @memcpy(msg[29..32], "www");
    msg[32] = 0xC0;
    msg[33] = 12;

    const rdata = try RData.parse(.CNAME, &msg, 28, 6);
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("www.example.com", try rdata.CNAME.str(&buf));
}

test "RData rejects RDATA names pointing into the header" {
    // owner name 的 skip 路径已按 #2 拒绝这类指针；RDATA 内的域名必须同样拒绝，
    // 否则同一个畸形指针换个位置就能通过（CNAME/NS/MX/SOA/SRV 都走 advanceName）。
    var msg: [64]u8 = undefined;
    @memset(&msg, 0);
    msg[12] = 0xC0;
    msg[13] = 0x02; // 指向偏移 2（header 内）
    try std.testing.expectError(error.InvalidOffset, RData.parse(.CNAME, &msg, 12, 2));
    try std.testing.expectError(error.InvalidOffset, RData.parse(.NS, &msg, 12, 2));

    // MX: preference(2) + 指向 header 的 exchange
    msg[12] = 0;
    msg[13] = 10;
    msg[14] = 0xC0;
    msg[15] = 0x02;
    try std.testing.expectError(error.InvalidOffset, RData.parse(.MX, &msg, 12, 4));
}

test "parseOptOptions keeps first COOKIE per RFC 7873 5.2 and rejects duplicate ECS" {
    const cookie1 = "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    const cookie2 = "\x00\x0a\x00\x08\x08\x07\x06\x05\x04\x03\x02\x01";
    const cookie_ignored = "\x00\x0a\x00\x03\xff\xff\xff";
    // RFC 7873 §5.2 / §5.3: 多条 COOKIE 只取最靠近头部的一条，后续忽略
    const opts1 = try parseOptOptions(cookie1 ++ cookie2);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &opts1.cookie.?.client);
    const opts2 = try parseOptOptions(cookie1 ++ cookie_ignored);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, &opts2.cookie.?.client);

    // 重复 ECS 按本库严格策略返回 MalformedECS
    const ecs1 = "\x00\x08\x00\x07\x00\x01\x18\x00\xc0\x00\x02";
    const ecs2_bad = "\x00\x08\x00\x04\x00\x09\x00\x00";
    try std.testing.expectError(error.MalformedECS, parseOptOptions(ecs1 ++ ecs1));
    try std.testing.expectError(error.MalformedECS, parseOptOptions(ecs1 ++ ecs2_bad));
}

test "parseECS rejects non-zero host bits beyond source_prefix (RFC 7871 §6)" {
    // IPv4 /20 末字节低 4 位须为 0：0xF1 非法，0xF0 合法
    const bad = "\x00\x08\x00\x07\x00\x01\x14\x00\xc0\xa8\xf1";
    try std.testing.expectError(error.MalformedECS, parseECS(bad));
    const ok = "\x00\x08\x00\x07\x00\x01\x14\x00\xc0\xa8\xf0";
    const ecs = (try parseECS(ok)).?;
    try std.testing.expectEqual(@as(u8, 20), ecs.source_prefix);
}

test "NSEC/TypeBitmap/CAA/keyTag enforce RFC 4034 and RFC 8659 constraints" {
    // NSEC 不允许空位图，也不允许带残尾/全零块/尾零字节的位图
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC, "\x00", 0, 1));
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC, "\x00\xff", 0, 2));
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC, "\x00\x00\x01\x00", 0, 4));
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC, "\x00\x00\x02\x40\x00", 0, 5));

    // NSEC3 允许空位图（空非终端），但拒绝尾零字节位图
    const n3_empty = "\x01\x00\x00\x01\x00" ++ "\x14\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14";
    _ = try RData.parse(.NSEC3, n3_empty, 0, n3_empty.len);
    const n3_bad = n3_empty ++ "\x00\x02\x40\x00";
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC3, n3_bad, 0, n3_bad.len));

    // CAA tag 仅允许 ASCII 字母与数字（RFC 8659 §4.1.1）
    try std.testing.expectError(error.InvalidRData, RData.parse(.CAA, "\x00\x06issue;", 0, 8));

    // keyTag 算法 1（RFC 4034 附录 B.1）：取公钥末 3 字节的前 16 位
    const alg1 = "\x01\x00\x03\x01" ++ "\x01\x03\xaa\xbb\xcc\xdd";
    try std.testing.expectEqual(@as(u16, 0xbbcc), keyTag(alg1));
}

test "RData.advanceName bounds wire scan to rdlength without reading into next RR" {
    // 报文完整，但第一条 CNAME 的 rdlength=2 截断了 "\x03com\x00"，后面紧跟字节 0x40（原本会误报 MalformedName）
    var msg: [32]u8 = @splat(0);
    msg[20] = 3;
    msg[21] = 'c';
    msg[22] = 0x40; // 下一条记录中的字节，不应被本条 RDATA 读取
    try std.testing.expectError(error.InvalidRData, RData.parse(.CNAME, &msg, 20, 2));
}

test "RData.advanceName agrees with NameCursor on pointer/limit validation" {
    // 当 rdlength 完整覆盖 RDATA 名字线格式时，RData.parse(.CNAME) 内部的 advanceName
    // 必须与 NameCursor.initInMessage 对合法/越界/指向header/成环/超长标签/255上限给出相同判定。
    var msg_ok_ptr: [32]u8 = @splat(0);
    @memcpy(msg_ok_ptr[12..17], "\x03com\x00");
    @memcpy(msg_ok_ptr[20..26], "\x03www\xC0\x0C");

    var msg_hdr_ptr: [32]u8 = @splat(0);
    @memcpy(msg_hdr_ptr[20..22], "\xC0\x0B"); // 指向偏移 11（header 内）

    var msg_oob_ptr: [32]u8 = @splat(0);
    @memcpy(msg_oob_ptr[20..22], "\xC0\x30"); // 指向偏移 48（越界）

    var msg_loop: [32]u8 = @splat(0);
    @memcpy(msg_loop[12..14], "\xC0\x14");
    @memcpy(msg_loop[20..22], "\xC0\x0C"); // 互指成环

    var msg_bad_lbl: [32]u8 = @splat(0);
    msg_bad_lbl[12] = 0x40; // 指针目标处为保留/扩展标签类型
    @memcpy(msg_bad_lbl[20..22], "\xC0\x0C");

    // 255（合法）与 256（超长）通过压缩指针展开
    var msg_255: [300]u8 = @splat('a');
    @memset(msg_255[0..12], 0);
    msg_255[12] = 63;
    msg_255[76] = 63;
    msg_255[140] = 63;
    msg_255[204] = 0; // 偏移 12 处为 3×63 + 根 = 193 字节
    // 偏移 210 处放 61 字节标签 + 指向 12 的指针 -> 展开总长 62 + 193 = 255（合法）
    msg_255[210] = 61;
    msg_255[272] = 0xC0;
    msg_255[273] = 12;

    var msg_256 = msg_255;
    // 偏移 210 处改为 62 字节标签 + 指向 12 的指针 -> 展开总长 63 + 193 = 256（NameTooLong）
    msg_256[210] = 62;
    msg_256[273] = 0xC0;
    msg_256[274] = 12;

    const Case = struct { buf: []const u8, off: usize, rdlen: u16 };
    const cases = [_]Case{
        .{ .buf = &msg_ok_ptr, .off = 12, .rdlen = 5 },
        .{ .buf = &msg_ok_ptr, .off = 20, .rdlen = 6 },
        .{ .buf = &msg_hdr_ptr, .off = 20, .rdlen = 2 },
        .{ .buf = &msg_oob_ptr, .off = 20, .rdlen = 2 },
        .{ .buf = &msg_loop, .off = 20, .rdlen = 2 },
        .{ .buf = &msg_bad_lbl, .off = 20, .rdlen = 2 },
        .{ .buf = &msg_255, .off = 210, .rdlen = 64 },
        .{ .buf = &msg_256, .off = 210, .rdlen = 65 },
    };

    for (cases) |c| {
        const rdata_err: ?anyerror = if (RData.parse(.CNAME, c.buf, c.off, c.rdlen)) |_| null else |e| e;
        var cur = NameCursor.initInMessage(c.buf, c.off);
        const cur_err: ?anyerror = while (true) {
            if (cur.next()) |lbl| {
                if (lbl == null) break null;
            } else |e| break e;
        };
        try std.testing.expectEqual(cur_err, rdata_err);
    }
}

test "validateSvcParams enforces RFC 9460 §7 well-known SvcParamValue formats" {
    // mandatory(0) 列出 port(3)，且 port(3)=443 实际存在 -> 合法
    try validateSvcParams("\x00\x00\x00\x02\x00\x03" ++ "\x00\x03\x00\x02\x01\xbb");
    // mandatory(0) 列出的 key(4) 未出现 -> InvalidRData
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x00\x00\x02\x00\x04" ++ "\x00\x03\x00\x02\x01\xbb"));
    // mandatory(0) 包含 0 自身 -> InvalidRData
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x00\x00\x02\x00\x00"));
    // alpn(1) 含零长协议名或截断 -> InvalidRData；合法 "h2" 通过
    try validateSvcParams("\x00\x01\x00\x03\x02h2");
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x01\x00\x01\x00"));
    // no-default-alpn(2) 必须为空值，且必须伴随 alpn(1)（RFC 9460 §7.1.1 / §2.4.3）
    try validateSvcParams("\x00\x01\x00\x03\x02h2" ++ "\x00\x02\x00\x00");
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x02\x00\x00")); // 缺少 alpn
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x01\x00\x03\x02h2" ++ "\x00\x02\x00\x01\x00")); // 非空值
    // ipv4hint(4) 须 4N 非空；ipv6hint(6) 须 16N 非空
    try validateSvcParams("\x00\x04\x00\x04\xc0\x00\x02\x01");
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x04\x00\x03\xc0\x00\x02"));
    try std.testing.expectError(error.InvalidRData, validateSvcParams("\x00\x06\x00\x08\x20\x01\x0d\xb8\x00\x00\x00\x01"));
}

test "OptOptionIterator iterates recognized and generic EDNS options (EDE/NSID)" {
    // NSID(3)="ns1" + EDE(15, info_code=18 Prohibited) + COOKIE(10)
    const raw = "\x00\x03\x00\x03ns1" ++
        "\x00\x0f\x00\x02\x00\x12" ++
        "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    const opts = try parseOptOptions(raw);
    try std.testing.expect(opts.cookie != null);
    var it = opts.iterator();
    const o1 = (try it.next()).?;
    try std.testing.expectEqual(OptionCode.NSID, o1.code);
    try std.testing.expectEqualStrings("ns1", o1.data);
    const o2 = (try it.next()).?;
    try std.testing.expectEqual(OptionCode.EDE, o2.code);
    try std.testing.expectEqualSlices(u8, "\x00\x12", o2.data);
    const o3 = (try it.next()).?;
    try std.testing.expectEqual(OptionCode.COOKIE, o3.code);
    try std.testing.expect((try it.next()) == null);

    // 截断 TLV 载荷时 OptOptionIterator.next 必须保持 pos 不变，再次调用仍稳定返回 InvalidRData
    var trunc_it = OptOptionIterator{ .raw = "\x00\x03\x00\x04ns" };
    try std.testing.expectError(error.InvalidRData, trunc_it.next());
    try std.testing.expectEqual(@as(usize, 0), trunc_it.pos);
    try std.testing.expectError(error.InvalidRData, trunc_it.next());
    try std.testing.expectEqual(@as(usize, 0), trunc_it.pos);
}

test "DS, RRSIG and NSEC3 reject empty cryptographic payloads and invalid RRSIG labels" {
    // DS 仅 4 字节头无 digest -> InvalidRData
    try std.testing.expectError(error.InvalidRData, RData.parse(.DS, "\x30\x39\x08\x02", 0, 4));
    // RRSIG 无 signature（signer 根后立即结束） -> InvalidRData
    const rrsig_empty_sig = "\x00\x01\x08\x02\x00\x00\x0e\x10\x5f\x00\x00\x00\x5e\x00\x00\x00\x30\x39\x00";
    try std.testing.expectError(error.InvalidRData, RData.parse(.RRSIG, rrsig_empty_sig, 0, rrsig_empty_sig.len));
    // RRSIG labels=128 (>127) -> InvalidRData
    const rrsig_bad_labels = "\x00\x01\x08\x80\x00\x00\x0e\x10\x5f\x00\x00\x00\x5e\x00\x00\x00\x30\x39\x00SIG";
    try std.testing.expectError(error.InvalidRData, RData.parse(.RRSIG, rrsig_bad_labels, 0, rrsig_bad_labels.len));
    // NSEC3 未知哈希算法但 hash_len=0 -> InvalidRData
    try std.testing.expectError(error.InvalidRData, RData.parse(.NSEC3, "\x02\x00\x00\x01\x00\x00", 0, 6));
}

test "validateOptOptionsForEncode rejects duplicate or malformed trailing COOKIE" {
    const c1 = "\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08";
    const c2 = "\x00\x0a\x00\x08\x08\x07\x06\x05\x04\x03\x02\x01";
    const c_bad = "\x00\x0a\x00\x03\xff\xff\xff";
    const v = try validateOptOptionsForEncode(c1);
    try std.testing.expect(v.has_cookie and !v.has_ecs);
    try std.testing.expectError(error.MalformedCookie, validateOptOptionsForEncode(c1 ++ c2));
    try std.testing.expectError(error.MalformedCookie, validateOptOptionsForEncode(c1 ++ c_bad));
}

test "RData.parse distinguishes InvalidType (QTYPE/Meta-TYPE/Reserved) from UnknownType (RFC 3597 §3)" {
    for ([_]u16{ 0, 128, 249, 250, 251, 252, 253, 254, 255, 65535 }) |bad| {
        try std.testing.expectError(error.InvalidType, RData.parse(@fromBackingInt(bad), "", 0, 0));
    }
    // 合法未知数据 RR 类型（如 99、65000）仍返回 UnknownType 供 RFC 3597 透明处理
    try std.testing.expectError(error.UnknownType, RData.parse(@fromBackingInt(99), "", 0, 0));
    try std.testing.expectError(error.UnknownType, RData.parse(@fromBackingInt(65000), "", 0, 0));
}

test "RData.parse supports CDS, CDNSKEY, DNAME, HINFO, SSHFP, and TLSA" {
    const hdr: [12]u8 = @splat(0);

    // CDS & CDNSKEY
    const cds = try RData.parse(.CDS, "\x30\x39\x08\x02\xde\xad\xbe\xef", 0, 8);
    try std.testing.expectEqual(@as(u16, 0x3039), cds.CDS.key_tag);
    const cdnskey = try RData.parse(.CDNSKEY, "\x01\x01\x03\x08KEY!", 0, 8);
    try std.testing.expectEqual(@as(u16, 257), cdnskey.CDNSKEY.flags);

    // DNAME（禁止压缩指针与残尾字节）
    const dname_msg = hdr ++ "\x06target\x07example\x00";
    const dname = try RData.parse(.DNAME, dname_msg, 12, 16);
    var nbuf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("target.example", try dname.DNAME.str(&nbuf));
    try std.testing.expectError(error.MalformedName, RData.parse(.DNAME, "\xc0\x0c", 0, 2));
    try std.testing.expectError(error.InvalidRData, RData.parse(.DNAME, "\x00\xff", 0, 2));

    // HINFO（RFC 8482: CPU="RFC8482", OS=""）
    const hinfo = try RData.parse(.HINFO, "\x07RFC8482\x00", 0, 9);
    try std.testing.expectEqualStrings("RFC8482", hinfo.HINFO.cpu);
    try std.testing.expectEqualStrings("", hinfo.HINFO.os);
    try std.testing.expectError(error.InvalidRData, RData.parse(.HINFO, "\x03cpu", 0, 4));
    try std.testing.expectError(error.InvalidRData, RData.parse(.HINFO, "\x01a\x01b\xff", 0, 5));

    // SSHFP & TLSA
    const sshfp = try RData.parse(.SSHFP, "\x04\x02\xaa\xbb\xcc", 0, 5);
    try std.testing.expectEqual(@as(u8, 4), sshfp.SSHFP.algorithm);
    try std.testing.expectEqualSlices(u8, "\xaa\xbb\xcc", sshfp.SSHFP.fingerprint);
    try std.testing.expectError(error.InvalidRData, RData.parse(.SSHFP, "\x04\x02", 0, 2));

    const tlsa = try RData.parse(.TLSA, "\x03\x01\x01\x11\x22\x33", 0, 6);
    try std.testing.expectEqual(@as(u8, 3), tlsa.TLSA.usage);
    try std.testing.expectEqualSlices(u8, "\x11\x22\x33", tlsa.TLSA.cert_data);
    try std.testing.expectError(error.InvalidRData, RData.parse(.TLSA, "\x03\x01\x01", 0, 3));
}

test "RData.parse enforces SVCB/HTTPS AliasMode rules (RFC 9460 §2.4.2 / §2.5.1)" {
    const hdr: [12]u8 = @splat(0);
    var nbuf: [256]u8 = undefined;
    // 1. AliasMode TargetName 为根 "." -> 合法（RFC 9460 §2.5.1 表示服务不可用/不存在），且忽略任何 SvcParams
    for ([_]Type{ .SVCB, .HTTPS }) |t| {
        const root_alias = hdr ++ "\x00\x00\x00"; // priority=0, target="."
        const rd_root = try RData.parse(t, root_alias, 12, root_alias.len - 12);
        const svcb_root = if (t == .SVCB) rd_root.SVCB else rd_root.HTTPS;
        try std.testing.expectEqual(@as(u16, 0), svcb_root.priority);
        try std.testing.expectEqualStrings(".", try svcb_root.target.str(&nbuf));
        try std.testing.expectEqual(@as(usize, 0), svcb_root.params.len);

        const root_alias_with_params = hdr ++ "\x00\x00\x00\x00\x03\x00\x02\x01\xbb";
        const rd_root_p = try RData.parse(t, root_alias_with_params, 12, root_alias_with_params.len - 12);
        const svcb_root_p = if (t == .SVCB) rd_root_p.SVCB else rd_root_p.HTTPS;
        try std.testing.expectEqual(@as(u16, 0), svcb_root_p.priority);
        try std.testing.expectEqualStrings(".", try svcb_root_p.target.str(&nbuf));
        try std.testing.expectEqual(@as(usize, 0), svcb_root_p.params.len);
    }

    // 2. AliasMode 携带乱序/截断/合法 SvcParams -> 接收方必须忽略参数，记录本身成功且 params 为空
    const alias_bad_order = hdr ++ "\x00\x00\x05alias\x07example\x00" ++ "\x00\x02\x00\x00\x00\x01\x00\x00";
    const rd1 = try RData.parse(.HTTPS, alias_bad_order, 12, alias_bad_order.len - 12);
    try std.testing.expectEqual(@as(u16, 0), rd1.HTTPS.priority);
    try std.testing.expectEqual(@as(usize, 0), rd1.HTTPS.params.len);
    try std.testing.expectEqualStrings("alias.example", try rd1.HTTPS.target.str(&nbuf));

    const alias_trunc_tlv = hdr ++ "\x00\x00\x05alias\x07example\x00" ++ "\xff";
    const rd2 = try RData.parse(.SVCB, alias_trunc_tlv, 12, alias_trunc_tlv.len - 12);
    try std.testing.expectEqual(@as(usize, 0), rd2.SVCB.params.len);
    try std.testing.expectEqualStrings("alias.example", try rd2.SVCB.target.str(&nbuf));

    const alias_valid_params = hdr ++ "\x00\x00\x05alias\x07example\x00" ++ "\x00\x03\x00\x02\x01\xbb";
    const rd3 = try RData.parse(.HTTPS, alias_valid_params, 12, alias_valid_params.len - 12);
    try std.testing.expectEqual(@as(usize, 0), rd3.HTTPS.params.len);

    // 3. ServiceMode 仍允许根 "." TargetName 并严格校验 SvcParams
    const svc_root_ok = hdr ++ "\x00\x01\x00\x00\x03\x00\x02\x01\xbb";
    const rd4 = try RData.parse(.HTTPS, svc_root_ok, 12, svc_root_ok.len - 12);
    try std.testing.expectEqualStrings(".", try rd4.HTTPS.target.str(&nbuf));
    try std.testing.expectEqual(@as(usize, 6), rd4.HTTPS.params.len);

    const svc_bad = "\x00\x01\x00\x00\x02\x00\x00\x00\x01\x00\x00";
    try std.testing.expectError(error.InvalidRData, RData.parse(.HTTPS, svc_bad, 0, svc_bad.len));
}

test "RData.parse rejects DNSKEY/CDNSKEY with protocol != 3 (RFC 4034 §2.1.2)" {
    for ([_]Type{ .DNSKEY, .CDNSKEY }) |t| {
        for ([_]u8{ 0, 1, 2, 4, 255 }) |bad_proto| {
            const rdata = [_]u8{ 0x01, 0x00, bad_proto, 0x08, 'A', 'B', 'C', 'D' };
            try std.testing.expectError(error.InvalidRData, RData.parse(t, &rdata, 0, rdata.len));
        }
        // protocol == 3 允许空公钥（算法长度由调用方校验）
        const empty_key = "\x01\x00\x03\x08";
        const rd = try RData.parse(t, empty_key, 0, empty_key.len);
        const key = if (t == .DNSKEY) rd.DNSKEY else rd.CDNSKEY;
        try std.testing.expectEqual(@as(u8, 3), key.protocol);
        try std.testing.expectEqual(@as(usize, 0), key.public_key.len);
    }
}

test "RData.parseUpdate handles RFC 2136 CLASS NONE/ANY prerequisites and updates" {
    const c_in = @backingInt(Class.IN);
    const c_none = @backingInt(Class.NONE);
    const c_any = @backingInt(Class.ANY);

    // 1. CLASS NONE 删除单条 A / TXT（RFC 2136 §2.5.4）
    const a_rd = (try RData.parseUpdate(.A, c_none, &[_]u8{ 192, 0, 2, 1 }, 0, 4)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 1 }, &a_rd.A);
    const txt_rd = (try RData.parseUpdate(.TXT, c_none, "\x05hello", 0, 6)).?;
    var it = txt_rd.TXT.iterator();
    try std.testing.expectEqualStrings("hello", (try it.next()).?);
    try std.testing.expect((try it.next()) == null);
    // 畸形 RDATA 仍返回 InvalidRData
    try std.testing.expectError(error.InvalidRData, RData.parseUpdate(.A, c_none, "\x01\x02", 0, 2));

    // 2. CLASS ANY 的 RRset 存在性前提 / 删除 RRset / 名称已使用前提（RFC 2136 §2.4.1 / §2.4.4 / §2.5.2 / §2.5.3）
    try std.testing.expect((try RData.parseUpdate(.A, c_any, "", 0, 0)) == null);
    try std.testing.expect((try RData.parseUpdate(.TXT, c_any, "", 0, 0)) == null);
    try std.testing.expect((try RData.parseUpdate(.ANY, c_any, "", 0, 0)) == null);
    // 未知数据 RR 类型（RFC 3597）在 rdlength == 0 时同样允许作为存在性前提
    try std.testing.expect((try RData.parseUpdate(@fromBackingInt(99), c_any, "", 0, 0)) == null);
    // CLASS ANY 携带非空 RDATA 非法
    try std.testing.expectError(error.InvalidRData, RData.parseUpdate(.A, c_any, "\x01\x02\x03\x04", 0, 4));
    try std.testing.expectError(error.InvalidRData, RData.parseUpdate(.ANY, c_any, "\x00", 0, 1));

    // 3. CLASS NONE 的空 RDATA 前提（§2.4.3 RRset 不存在 / §2.4.5 名称未使用）
    try std.testing.expect((try RData.parseUpdate(.A, c_none, "", 0, 0)) == null);
    try std.testing.expect((try RData.parseUpdate(.ANY, c_none, "", 0, 0)) == null);
    try std.testing.expectError(error.InvalidRData, RData.parseUpdate(.ANY, c_none, "\x00", 0, 1));

    // 4. 常规数据类走标准校验（不允许 TYPE ANY 或 A 记录空 RDATA）
    const in_a = (try RData.parseUpdate(.A, c_in, &[_]u8{ 1, 2, 3, 4 }, 0, 4)).?;
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4 }, &in_a.A);
    try std.testing.expectError(error.InvalidRData, RData.parseUpdate(.A, c_in, "", 0, 0));
    try std.testing.expectError(error.InvalidType, RData.parseUpdate(.ANY, c_in, "", 0, 0));

    // 5. 保留类、OPT 与非 ANY 的 Meta-TYPE 仍被拒绝
    try std.testing.expectError(error.InvalidClass, RData.parseUpdate(.A, 0, "", 0, 0));
    try std.testing.expectError(error.InvalidClass, RData.parseUpdate(.A, 0xFFFF, "", 0, 0));
    try std.testing.expectError(error.UseEdns, RData.parseUpdate(.OPT, c_any, "", 0, 0));
    try std.testing.expectError(error.InvalidType, RData.parseUpdate(.AXFR, c_any, "", 0, 0));
    try std.testing.expectError(error.InvalidType, RData.parseUpdate(.TSIG, c_none, "", 0, 0));
    try std.testing.expectError(error.PacketTooShort, RData.parseUpdate(.A, c_any, "", 1, 0));
}

test "RData.parse standalone RDATA slices resolve returned Name fields and enforce 64KiB cap" {
    var nbuf: [256]u8 = undefined;

    const svcb_rdata = "\x00\x00\x03svc\x07example\x03net\x00";
    const svcb = try RData.parse(.SVCB, svcb_rdata, 0, svcb_rdata.len);
    try std.testing.expectEqualStrings("svc.example.net", try svcb.SVCB.target.str(&nbuf));

    const short_dname = "\x03com\x00";
    const dname = try RData.parse(.DNAME, short_dname, 0, short_dname.len);
    try std.testing.expectEqualStrings("com", try dname.DNAME.str(&nbuf));

    const short_cname = "\x01a\x03com\x00";
    const cname = try RData.parse(.CNAME, short_cname, 0, short_cname.len);
    try std.testing.expectEqualStrings("a.com", try cname.CNAME.str(&nbuf));
    try std.testing.expectEqual(std.math.Order.gt, try cname.CNAME.canonicalCompare(dname.DNAME));

    const big = try std.testing.allocator.alloc(u8, 70000);
    defer std.testing.allocator.free(big);
    @memset(big, 0);
    @memcpy(big[20..25], "\x03com\x00");
    try std.testing.expectError(error.MessageTooLong, RData.parse(.CNAME, big, 20, 5));
    try std.testing.expectError(error.MessageTooLong, RData.parse(.DNAME, big, 20, 5));
}
