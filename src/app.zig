const std = @import("std");
const config = @import("config");

const c = @import("./bindings.zig");

const Request = @import("./request.zig").Request;
const Response = @import("./response.zig").Response;
const WebSocket = @import("./ws.zig").uWSWebSocket;

const InternalMethod = @import("./internal.zig").InternalMethod;

const info = std.log.scoped(.uws_debug).info;

pub const Method = enum(u8) {
    GET,
    POST,
    PUT,
    OPTIONS,
    DELETE,
    PATCH,
    HEAD,
    CONNECT,
    TRACE,
};

pub const uWSApp = opaque {
    pub const Group = @import("./Group.zig");

    pub const init = if (config.is_ssl) initSSL else initNoSSL;

    pub const deinit = c.uws_app_destroy;
    pub const run = c.uws_app_run;
    pub const close = c.uws_app_close;

    pub const get = AppMethod(.GET);
    pub const post = AppMethod(.POST);
    pub const put = AppMethod(.PUT);
    pub const options = AppMethod(.OPTIONS);
    pub const delete = AppMethod(.DELETE);
    pub const patch = AppMethod(.PATCH);
    pub const head = AppMethod(.HEAD);
    pub const connect = AppMethod(.CONNECT);
    pub const trace = AppMethod(.TRACE);
    pub const any = AppMethod(.ANY);

    fn initSSL(opt: c.SSLSocketOptions) !*uWSApp {
        const app = c.uws_create_app(opt);
        if (app) |ptr| return ptr;
        return error.CouldNotCreateApp;
    }

    fn initNoSSL() !*uWSApp {
        const app = c.uws_create_app();
        if (app) |ptr| return ptr;
        return error.CouldNotCreateApp;
    }

    pub fn listen(self: *uWSApp, port: u16, handler: ?c.ListenHandler) void {
        c.uws_app_listen(self, port, handler);
    }

    pub fn group(self: *uWSApp, g: *Group.Group) !void {
        for (g.list.items) |item| {
            const pattern = try std.mem.concatWithSentinel(g.alloc, u8, &.{ g.base_path, item.pattern }, 0);
            switch (item.method) {
                .GET => self.get(pattern, item.handler),
                .POST => self.post(pattern, item.handler),
                .PUT => self.put(pattern, item.handler),
                .OPTIONS => self.options(pattern, item.handler),
                .DELETE => self.delete(pattern, item.handler),
                .PATCH => self.patch(pattern, item.handler),
                .HEAD => self.head(pattern, item.handler),
                .CONNECT => self.connect(pattern, item.handler),
                .TRACE => self.trace(pattern, item.handler),
                .ANY => self.any(pattern, item.handler),
            }
        }
    }

    pub inline fn comptimeGroup(self: *uWSApp, g: *const Group.ComptimeGroup) void {
        inline for (g.list) |item| {
            switch (item.method) {
                .GET => _ = self.get(g.base_path ++ item.pattern, item.handler),
                .POST => _ = self.post(g.base_path ++ item.pattern, item.handler),
                .PUT => _ = self.put(g.base_path ++ item.pattern, item.handler),
                .OPTIONS => _ = self.options(g.base_path ++ item.pattern, item.handler),
                .DELETE => _ = self.delete(g.base_path ++ item.pattern, item.handler),
                .PATCH => _ = self.patch(g.base_path ++ item.pattern, item.handler),
                .HEAD => _ = self.head(g.base_path ++ item.pattern, item.handler),
                .CONNECT => _ = self.connect(g.base_path ++ item.pattern, item.handler),
                .TRACE => _ = self.trace(g.base_path ++ item.pattern, item.handler),
                .ANY => _ = self.any(g.base_path ++ item.pattern, item.handler),
            }
        }
    }

    pub fn ws(self: *uWSApp, pattern: [:0]const u8, comptime behavior: c.WrappedWebSocketBehavior) *uWSApp {
        if (comptime config.debug_logs) {
            info("Registering WebSocket route: {s}", .{pattern});
        }

        var b: c.WebSocketBehavior = .{
            .compression = behavior.compression,
            .maxPayloadLength = behavior.max_payload_length,
            .idleTimeout = behavior.idle_timeout,
            .maxBackpressure = behavior.max_backpressure,
            .closeOnBackpressureLimit = behavior.close_on_backpressure_limit,
            .resetIdleTimeoutOnSend = behavior.reset_idle_timeout_on_send,
            .sendPingsAutomatically = behavior.send_pings_automatically,
            .maxLifetime = behavior.max_lifetime,
            .upgrade = behavior.upgrade,
            .open = behavior.open,
            .drain = behavior.drain,
        };

        if (behavior.message) |f| b.message = messageWrapper(f);
        if (behavior.dropped) |f| b.dropped = messageWrapper(f);
        if (behavior.ping) |f| b.ping = pingWrapper(f);
        if (behavior.pong) |f| b.pong = pingWrapper(f);
        if (behavior.close) |f| b.close = closeWrapper(f);
        if (behavior.subscription) |f| b.subscription = subscriptionWrapper(f);

        return c.uws_ws(self, pattern, b);
    }

    fn messageWrapper(handler: c.MessageHandler) fn (
        raw_ws: *WebSocket,
        message: [*]const u8,
        length: usize,
        opcode: c.Opcode,
    ) callconv(.c) void {
        return struct {
            fn messageHandler(raw_ws: *WebSocket, message: [*]const u8, length: usize, opcode: c.Opcode) callconv(.c) void {
                handler(raw_ws, message[0..length], opcode);
            }
        }.messageHandler;
    }

    fn pingWrapper(handler: c.PingPongHandler) fn (raw_ws: *WebSocket, message: [*]const u8, length: usize) callconv(.c) void {
        return struct {
            fn pingHandler(raw_ws: *WebSocket, message: [*]const u8, length: usize) callconv(.c) void {
                handler(raw_ws, message[0..length]);
            }
        }.pingHandler;
    }

    fn closeWrapper(handler: c.CloseHandler) fn (
        raw_ws: *WebSocket,
        code: c_int,
        message: [*]const u8,
        length: usize,
    ) callconv(.c) void {
        return struct {
            fn closeHandler(raw_ws: *WebSocket, code: c_int, message: [*]const u8, length: usize) callconv(.c) void {
                handler(raw_ws, code, if (length > 0) message[0..length] else null);
            }
        }.closeHandler;
    }

    fn subscriptionWrapper(handler: c.SubscriptionHandler) fn (
        raw_ws: *WebSocket,
        topic_name: [*]const u8,
        topic_name_length: usize,
        new_number_of_subscriber: c_int,
        old_number_of_subscriber: c_int,
    ) callconv(.c) void {
        return struct {
            fn subscriptionHandler(
                raw_ws: *WebSocket,
                topic_name: [*]const u8,
                topic_name_length: usize,
                new_number_of_subscriber: c_int,
                old_number_of_subscriber: c_int,
            ) callconv(.c) void {
                handler(raw_ws, topic_name[0..topic_name_length], new_number_of_subscriber, old_number_of_subscriber);
            }
        }.subscriptionHandler;
    }

    fn AppMethod(comptime method: InternalMethod) fn (self: *uWSApp, pattern: [:0]const u8, handler: c.MethodHandler) *uWSApp {
        comptime {
            const upper_method = @tagName(method);
            const log_str = std.fmt.comptimePrint("Registering {s} route: ", .{upper_method}) ++ "{s}";

            const lower_method = switch (method) {
                .GET => "get",
                .POST => "post",
                .PUT => "put",
                .OPTIONS => "options",
                .DELETE => "del",
                .PATCH => "patch",
                .HEAD => "head",
                .CONNECT => "connect",
                .TRACE => "trace",
                .ANY => "any",
            };

            return struct {
                fn f(self: *uWSApp, pattern: [:0]const u8, handler: c.MethodHandler) *uWSApp {
                    if (comptime config.debug_logs) {
                        info(log_str, .{pattern});
                    }

                    return @field(c, "uws_app_" ++ lower_method)(self, pattern.ptr, handler);
                }
            }.f;
        }
    }
};
