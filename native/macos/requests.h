// Request records are confined to the AppKit main thread. Framework replies
// may arrive on arbitrary queues; finish_request marshals them back to it.
static NSMutableDictionary<NSString *, id> *requests;

static NSString *begin_request(void) {
    if (!requests) requests = [NSMutableDictionary dictionary];
    if (requests.count >= 128) return nil;
    NSString *token = NSUUID.UUID.UUIDString;
    requests[token] = NSNull.null;
    return token;
}

static void finish_request(NSString *token, NSDictionary *result) {
    void (^complete)(void) = ^{
        if (requests[token] != NSNull.null) return;
        if ([result[@"ok"] boolValue]) {
            requests[token] = success(@{@"done": @YES, @"value": result[@"value"]});
        } else {
            requests[token] = result;
        }
    };
    if (NSThread.isMainThread) complete();
    else dispatch_async(dispatch_get_main_queue(), complete);
}

static NSDictionary *poll_request(NSDictionary *payload) {
    NSString *token = text(payload, @"request");
    if (!token.length || !requests[token]) return failure(@"Unknown native request.");
    id result = requests[token];
    if (result == NSNull.null) return success(@{@"done": @NO});
    [requests removeObjectForKey:token];
    return result;
}
