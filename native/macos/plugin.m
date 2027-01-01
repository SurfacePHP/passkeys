#import <AppKit/AppKit.h>
#define PLUGIN_ID "passkeys"
#include "abi.h"
#include "requests.h"
typedef void (^SurfaceCompletion)(id, NSString *);

#define SurfacePendingOperation SurfacePasskeyOperation
#define SurfaceAuthorizationSession SurfacePasskeySession
#include "../apple-operation.h"
#include "../apple-authorization.h"
#include "../apple-passkeys.h"

__attribute__((visibility("default"))) void surface_plugin_shutdown(void) {
    if (NSThread.isMainThread) [SurfacePendingOperation stopAll:nil];
    else dispatch_async(dispatch_get_main_queue(), ^{ [SurfacePendingOperation stopAll:nil]; });
}

static NSDictionary *dispatch(NSString *operation, NSDictionary *payload) {
    return submit(operation, payload, ^(NSString *token) {
        passkeys(operation, payload, ^(id value, NSString *error) {
            finish_request(token, error ? failure(error) : success(value));
        });
    });
}
