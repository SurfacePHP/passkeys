#import "SurfaceApplePlugin.h"
#if TARGET_OS_IOS
#define SurfacePendingOperation SurfacePasskeyOperation
#define SurfaceAuthorizationSession SurfacePasskeySession
#include "../apple-operation.h"
#include "../apple-authorization.h"
#include "../apple-passkeys.h"
#endif

SURFACE_APPLE_PLUGIN(passkeys, ^(NSString *op, NSDictionary *args, SurfaceCompletion done) {
#if TARGET_OS_IOS
    passkeys(op, args, done);
#else
    done(nil, @"unsupported_platform");
#endif
})
