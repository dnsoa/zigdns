//! 模糊测试入口。解析器直面不可信网络输入，核心不变量是：
//! 对任意字节序列既不 panic、不 UB、也不死循环——错误必须以 error 优雅返回。
//!
//! 平时随 `zig build test` 编译并跑一遍作冒烟；真正模糊用：
//!   zig build fuzz --fuzz
//! 或   zig build test --fuzz

const std = @import("std");
const Smith = std.testing.Smith;
const Message = @import("message.zig").Message;
const Edns = @import("message.zig").Edns;
const MessageParser = @import("parser.zig").MessageParser;
const NameIterator = @import("name.zig").NameIterator;
const formatDnsName = @import("name.zig").formatDnsName;
const parseECS = @import("rdata.zig").parseECS;
const parseCookie = @import("rdata.zig").parseCookie;

/// 从 Smith 取一段受控字节作为报文输入。
fn draw(s: *Smith, buf: []u8, hash: u32) []const u8 {
    const n = s.sliceWithHash(buf, hash);
    return buf[0..n];
}

/// 把一个 DNS 报文完整走一遍：header、question、所有 RR 的 rdata 与内嵌域名。
/// 任何一步出错都直接返回——目的是触发崩溃，不是校验正确性。
fn walk(input: []const u8) void {
    const msg = Message.parse(input) catch return;

    // 整包严格 EDNS 与 SectionParser 路径也一并走过
    if (msg.findEdns() catch null) |full_edns| {
        var opt_it = full_edns.optionsIterator();
        while (opt_it.next() catch null) |_| {}
    }
    {
        var secs = msg.sections();
        while (secs.nextQuestion() catch null) |_| {}
        while (secs.nextAnswer() catch null) |_| {}
        while (secs.nextAuthority() catch null) |_| {}
        while (secs.nextAdditional() catch null) |_| {}
        _ = secs.edns();
        _ = secs.expectEnd() catch {};
    }

    var parser = MessageParser.init(input);
    var qi = parser.questions(msg.header.qdcount);
    while (qi.next() catch return) |_| {}

    const total = @as(u32, msg.header.ancount) + msg.header.nscount + msg.header.arcount;
    // 严格 EDNS 入口也一并走过（在跳过回答与权威区后消费附加区并校验包尾）
    {
        var edns_parser = parser;
        if (edns_parser.skipNonAdditionalRecords(@as(usize, msg.header.ancount) + msg.header.nscount)) |_| {
            if (edns_parser.consumeEdns(msg.header.arcount) catch null) |edns| {
                _ = Edns.fromOpt(edns.opt) catch {};
                _ = edns.params.preservingOptions().wireLen() catch {};
                var extra_buf: [512]u8 = undefined;
                _ = edns.params.withPreservedOptions(&extra_buf) catch {};
            }
            _ = edns_parser.expectEnd() catch {};
        } else |_| {}
    }
    var nbuf: [1024]u8 = undefined;
    var i: u32 = 0;
    while (i < total) : (i += 1) {
        const rr = (parser.nextRR() catch return) orelse break;
        const rd = parser.parseRData(rr) catch blk: {
            break :blk (parser.parseUpdateRData(rr) catch continue) orelse continue;
        };
        switch (rd) {
            .CNAME, .NS, .PTR, .DNAME => |n| {
                _ = n.str(&nbuf) catch {};
            },
            .MX => |mx| {
                _ = mx.exchange.str(&nbuf) catch {};
            },
            .SOA => |soa| {
                _ = soa.mname.str(&nbuf) catch {};
                _ = soa.rname.str(&nbuf) catch {};
            },
            .SRV => |srv| {
                _ = srv.target.str(&nbuf) catch {};
            },
            .TXT => |txt| {
                var it = txt.iterator();
                while (it.next() catch null) |_| {}
            },
            .SVCB, .HTTPS => |svcb| {
                _ = svcb.target.str(&nbuf) catch {};
                var it = svcb.iterator();
                while (it.next() catch null) |_| {}
            },
            .CAA => |caa| {
                _ = caa.tag;
                _ = caa.value;
            },
            .RRSIG => |sig| {
                _ = sig.signer.str(&nbuf) catch {};
            },
            .NSEC => |n| {
                _ = n.next_domain.str(&nbuf) catch {};
                var it = n.types.iterator();
                while (it.next() catch null) |_| {}
            },
            .NSEC3 => |n3| {
                var it = n3.types.iterator();
                while (it.next() catch null) |_| {}
            },
            else => {},
        }
    }
}

test "fuzz Message.parse + full walk" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [2048]u8 = undefined;
            walk(draw(s, &buf, 0xA1));
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}

test "fuzz Message.parseTcp + walk framed message" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [2048]u8 = undefined;
            const input = draw(s, &buf, 0xB2);
            _ = Message.parseTcp(input) catch {};
            if (input.len >= 2) {
                const l = std.mem.readInt(u16, input[0..2], .big);
                if (input.len >= 2 + @as(usize, l)) walk(input[2 .. 2 + l]);
            }
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}

test "fuzz formatNameAt / nameEqualsAt at arbitrary offsets" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [2048]u8 = undefined;
            const input = draw(s, &buf, 0xC3);
            if (input.len == 0) return;
            const parser = MessageParser.init(input);
            var nbuf: [256]u8 = undefined;
            // 少量派生偏移，覆盖典型/越界/压缩指针入口，避免 O(n^2)
            const offsets = [_]usize{ 0, 12, input[0] % input.len, input.len - 1 };
            for (offsets) |off| {
                _ = parser.formatNameAt(off, &nbuf) catch {};
                _ = parser.nameEqualsAt(off, "example.com") catch {};
            }
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}

test "fuzz NameIterator" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [2048]u8 = undefined;
            const input = draw(s, &buf, 0xD4);
            var it = NameIterator{ .buffer = input, .pos = 0 };
            var guard: usize = 0;
            while (guard < 100_000) : (guard += 1) {
                const label = it.next() catch break;
                if (label == null) break;
            }
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}

test "fuzz parseECS" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            _ = parseECS(draw(s, &buf, 0xE5)) catch {};
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}

test "fuzz parseCookie" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            _ = parseCookie(draw(s, &buf, 0xF6)) catch {};
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}

test "fuzz name presentation round-trip (formatDnsName -> Builder -> nameEqualsAt)" {
    const F = struct {
        fn one(_: void, s: *Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            const input = draw(s, &buf, 0x77);
            var pres_buf: [1024]u8 = undefined;
            const pres = formatDnsName(input, 0, &pres_buf) catch return;

            var pkt_buf: [512]u8 = undefined;
            var builder = try Message.Builder.init(&pkt_buf);
            try builder.addQuestion(pres, .A, 1);
            const pkt = builder.finish(.{ .id = 1 });

            var parser = MessageParser.init(pkt);
            const q = (try parser.nextQuestion()).?;
            try std.testing.expect(try parser.nameEqualsAt(q.name_pos, pres));
            var round_buf: [1024]u8 = undefined;
            const round_pres = try parser.formatNameAt(q.name_pos, &round_buf);
            try std.testing.expectEqualStrings(pres, round_pres);

            var compact_buf: [512]u8 = undefined;
            var compact = try Message.CompactBuilder.init(&compact_buf);
            try compact.addQuestionFrom(pkt, q);
            try compact.addARecord(pres, 60, .{ 127, 0, 0, 1 });
            const compact_pkt = compact.finish(.{ .id = 2, .qr = 1 });
            const parsed_compact = try Message.parse(compact_pkt);
            var secs = parsed_compact.sections();
            const cq = (try secs.nextQuestion()).?;
            try std.testing.expect(try secs.parser.nameEqualsAt(cq.name_pos, pres));
            const ans = (try secs.nextAnswer()).?;
            try std.testing.expect(try secs.parser.nameEqualsAt(ans.name_pos, pres));
            try secs.expectEnd();
        }
    };
    try std.testing.fuzz({}, F.one, .{});
}
