//! eBPF (`bpfel-freestanding`) 编译期门禁：确保核心解析、域名比对、EDNS 及响应构造路径
//! 满足 Linux 内核 eBPF 512B 总栈深上限且不生成 `__multi3` 等不受支持的外部符号调用。

const dns = @import("dns");

comptime {
    if (@sizeOf(dns.CompactBuilder) > 64) @compileError("CompactBuilder exceeds 64B XDP stack budget");
    if (@sizeOf(dns.Message.Builder) > 1088) @compileError("Builder exceeds 1088B per-CPU map budget");
    if (@sizeOf(dns.NameCursor) > 64) @compileError("NameCursor exceeds 64B single cache line budget");
}

export fn xdp_compact_reply(pkt: [*]u8, pkt_len: usize, max_len: usize, want_ptr: [*]const u8, want_len: usize) usize {
    if (pkt_len > max_len) return 0;
    const query = pkt[0..pkt_len];
    const msg = dns.Message.parse(query) catch return 0;
    if (msg.header.qr != 0 or msg.header.qdcount != 1) return 0;

    var b = dns.CompactBuilder.init(pkt[0..max_len]) catch return 0;
    const q = blk: {
        var secs = msg.sections();
        const q = (secs.nextQuestion() catch return 0) orelse return 0;
        secs.skipAnswers() catch return 0;
        secs.skipAuthorities() catch return 0;
        secs.skipAdditionals() catch return 0;
        secs.expectEnd() catch return 0;

        const matched = secs.nameEqualsAt(q.name_pos, want_ptr[0..want_len]) catch return 0;
        if (!matched) return 0;
        if (secs.ednsPtr()) |edns| {
            b.setEdnsPtr(edns) catch return 0;
        }
        break :blk q;
    };
    b.addQuestionFrom(query, q) catch return 0;
    b.addARecord(want_ptr[0..want_len], 60, .{ 93, 184, 216, 34 }) catch return 0;
    b.addARecord(want_ptr[0..want_len], 60, .{ 93, 184, 216, 35 }) catch return 0;
    return b.finish(.{ .id = msg.header.id, .rd = msg.header.rd, .qr = 1, .aa = 1 }).len;
}

pub const BpfReplyArgs = extern struct {
    pkt: [*]const u8,
    pkt_len: usize,
    out: [*]u8,
    out_len: usize,
    cname: [*]const u8,
    cname_len: usize,
};

export fn xdp_map_builder_reply(b: *dns.Message.Builder, args: *const BpfReplyArgs) usize {
    const query = args.pkt[0..args.pkt_len];
    const msg = dns.Message.parse(query) catch return 0;
    var p = dns.MessageParser.init(query);
    const q = (p.nextQuestion() catch return 0) orelse return 0;

    b.reset(args.out[0..args.out_len]) catch return 0;
    b.addQuestionFrom(query, q) catch return 0;
    const target = args.cname[0..args.cname_len];
    b.addCNAMERecord("www.example.com", 60, target) catch return 0;
    b.addARecord(target, 60, .{ 198, 51, 100, 1 }) catch return 0;
    return b.finish(.{ .id = msg.header.id, .rd = msg.header.rd, .qr = 1, .aa = 1 }).len;
}

export fn xdp_wire_compare(pkt: [*]const u8, len: usize, a_off: usize, b_off: usize) i8 {
    const ord = dns.canonicalCompareWire(pkt[0..len], a_off, pkt[0..len], b_off, dns.MESSAGE_POINTER_FLOOR) catch return -2;
    return switch (ord) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };
}
