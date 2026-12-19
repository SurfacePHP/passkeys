#import <AppKit/AppKit.h>
#define PLUGIN_ID "passkeys"
#include "abi.h"
#include "requests.h"
typedef void (^SurfaceCompletion)(id, NSString *);

#import <AuthenticationServices/AuthenticationServices.h>

static NSString *encodeURL(NSData *bytes) {
    NSString *text = [bytes base64EncodedStringWithOptions:0];
    text = [text stringByReplacingOccurrencesOfString:@"+" withString:@"-"];
    text = [text stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    return [text stringByReplacingOccurrencesOfString:@"=" withString:@""];
}

static NSData *decodeURL(NSString *text) {
    if (![text isKindOfClass:NSString.class]) return nil;
    NSString *base = [text stringByReplacingOccurrencesOfString:@"-" withString:@"+"];
    base = [base stringByReplacingOccurrencesOfString:@"_" withString:@"/"];
    while (base.length % 4) base = [base stringByAppendingString:@"="];
    NSData *bytes = [[NSData alloc] initWithBase64EncodedString:base options:0];
    return [encodeURL(bytes) isEqualToString:text] ? bytes : nil;
}

@interface SurfacePasskeys : NSObject <ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding>
@property(nonatomic, strong) ASAuthorizationController *controller;
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, copy) SurfaceCompletion completion;
@property(nonatomic) BOOL registering;
@end

@implementation SurfacePasskeys
- (ASPresentationAnchor)presentationAnchorForAuthorizationController:(ASAuthorizationController *)controller {
    return self.window;
}

- (void)finish:(id)value error:(NSString *)error {
    SurfaceCompletion done = self.completion;
    self.completion = nil;
    self.controller = nil;
    self.window = nil;
    if (done) done(value, error);
}

- (void)authorizationController:(ASAuthorizationController *)controller didCompleteWithError:(NSError *)error {
    if (controller != self.controller) return;
    BOOL cancelled = [error.domain isEqual:ASAuthorizationErrorDomain] && error.code == ASAuthorizationErrorCanceled;
    NSString *reason = self.registering ? @"registration_failed" : @"authentication_failed";
    [self finish:nil error:(cancelled ? @"cancelled" : reason)];
}

- (void)authorizationController:(ASAuthorizationController *)controller didCompleteWithAuthorization:(ASAuthorization *)auth {
    if (controller != self.controller) return;
    NSMutableDictionary *response = [NSMutableDictionary dictionary];
    if (self.registering && [auth.credential isKindOfClass:ASAuthorizationPlatformPublicKeyCredentialRegistration.class]) {
        ASAuthorizationPlatformPublicKeyCredentialRegistration *registration = (id)auth.credential;
        if (!registration.rawAttestationObject.length) { [self finish:nil error:@"invalid_credential"]; return; }
        response[@"attestationObject"] = encodeURL(registration.rawAttestationObject);
    } else if (!self.registering && [auth.credential isKindOfClass:ASAuthorizationPlatformPublicKeyCredentialAssertion.class]) {
        ASAuthorizationPlatformPublicKeyCredentialAssertion *assertion = (id)auth.credential;
        response[@"authenticatorData"] = encodeURL(assertion.rawAuthenticatorData);
        response[@"signature"] = encodeURL(assertion.signature);
        response[@"userHandle"] = assertion.userID.length ? encodeURL(assertion.userID) : (id)NSNull.null;
    } else {
        [self finish:nil error:@"invalid_credential"]; return;
    }
    id<ASPublicKeyCredential> credential = (id)auth.credential;
    NSString *identifier = encodeURL(credential.credentialID);
    response[@"clientDataJSON"] = encodeURL(credential.rawClientDataJSON);
    [self finish:@{@"id": identifier, @"rawId": identifier, @"type": @"public-key",
                   @"clientExtensionResults": @{}, @"response": response} error:nil];
}

- (void)start:(NSString *)op args:(NSDictionary *)args done:(SurfaceCompletion)done {
    if (self.controller) { done(nil, @"busy"); return; }
    self.registering = [op isEqualToString:@"register"];
    if (!self.registering && ![op isEqualToString:@"authenticate"]) { done(nil, @"unknown_operation"); return; }
    NSDictionary *rp = [args[@"rp"] isKindOfClass:NSDictionary.class] ? args[@"rp"] : nil;
    NSString *domain = self.registering ? rp[@"id"] : args[@"rpId"];
    NSData *challenge = decodeURL(args[@"challenge"]);
    if (![domain isKindOfClass:NSString.class] || !domain.length || challenge.length < 16) {
        done(nil, @"invalid_request"); return;
    }
    ASAuthorizationPlatformPublicKeyCredentialProvider *provider =
        [[ASAuthorizationPlatformPublicKeyCredentialProvider alloc] initWithRelyingPartyIdentifier:domain];
    ASAuthorizationRequest *request;
    if (self.registering) {
        NSDictionary *user = [args[@"user"] isKindOfClass:NSDictionary.class] ? args[@"user"] : nil;
        NSData *handle = decodeURL(user[@"id"]);
        if (!handle.length || handle.length > 64 || ![user[@"name"] isKindOfClass:NSString.class] ||
            ![user[@"displayName"] isKindOfClass:NSString.class]) { done(nil, @"invalid_request"); return; }
        ASAuthorizationPlatformPublicKeyCredentialRegistrationRequest *create =
            [provider createCredentialRegistrationRequestWithChallenge:challenge name:user[@"name"] userID:handle];
        create.displayName = user[@"displayName"];
        create.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired;
        request = create;
    } else {
        ASAuthorizationPlatformPublicKeyCredentialAssertionRequest *get =
            [provider createCredentialAssertionRequestWithChallenge:challenge];
        get.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired;
        NSMutableArray *allowed = [NSMutableArray array];
        if (![args[@"allowCredentials"] isKindOfClass:NSArray.class]) { done(nil, @"invalid_request"); return; }
        for (NSDictionary *item in args[@"allowCredentials"]) {
            NSData *identifier = [item isKindOfClass:NSDictionary.class] ? decodeURL(item[@"id"]) : nil;
            if (!identifier.length) { done(nil, @"invalid_request"); return; }
            [allowed addObject:[[ASAuthorizationPlatformPublicKeyCredentialDescriptor alloc] initWithCredentialID:identifier]];
        }
        if (allowed.count) get.allowedCredentials = allowed;
        request = get;
    }
    self.window = NSApp.keyWindow ?: NSApp.mainWindow;
    if (!self.window) { done(nil, @"no_presenter"); return; }
    self.completion = done;
    self.controller = [[ASAuthorizationController alloc] initWithAuthorizationRequests:@[request]];
    self.controller.delegate = self;
    self.controller.presentationContextProvider = self;
    [self.controller performRequests];
}
@end

static NSDictionary *dispatch(NSString *operation, NSDictionary *payload) {
    __block NSDictionary *response;
    void (^work)(void) = ^{
        if ([operation isEqual:@"poll"]) { response = poll_request(payload); return; }
        NSString *token = begin_request();
        if (!token) { response = failure(@"busy"); return; }
        static SurfacePasskeys *keys;
        if (!keys) keys = [SurfacePasskeys new];
        [keys start:operation args:payload done:^(id value, NSString *reason) {
            finish_request(token, reason ? failure(reason) : success(value));
        }];
        response = success(@{@"request":token});
    };
    if (NSThread.isMainThread) work(); else dispatch_sync(dispatch_get_main_queue(),work);
    return response;
}
