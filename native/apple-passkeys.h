#include <arpa/inet.h>

static NSString *encodeURL(NSData *bytes) {
    NSString *text = [bytes base64EncodedStringWithOptions:0];
    text = [text stringByReplacingOccurrencesOfString:@"+" withString:@"-"];
    text = [text stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    return [text stringByReplacingOccurrencesOfString:@"=" withString:@""];
}

static NSData *decodeURL(NSString *text, NSUInteger limit) {
    if (![text isKindOfClass:NSString.class] || !text.length || text.length > (limit * 4 + 2) / 3) return nil;
    NSString *base = [text stringByReplacingOccurrencesOfString:@"-" withString:@"+"];
    base = [base stringByReplacingOccurrencesOfString:@"_" withString:@"/"];
    while (base.length % 4) base = [base stringByAppendingString:@"="];
    NSData *bytes = [[NSData alloc] initWithBase64EncodedString:base options:0];
    return bytes.length <= limit && [encodeURL(bytes) isEqualToString:text] ? bytes : nil;
}

static BOOL validDomain(NSString *domain) {
    struct in_addr ip;
    if (!surfaceText(domain, 253) || inet_pton(AF_INET, domain.UTF8String, &ip) == 1) return NO;
    NSArray *labels = [domain componentsSeparatedByString:@"."];
    if (labels.count < 2) return NO;
    for (NSString *label in labels) {
        if (!surfaceMatches(label, @"\\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\z")) return NO;
    }
    return YES;
}

static BOOL displayField(id value) {
    return surfaceText(value, 256) && surfaceMatches(value, @"\\A[^\\x00-\\x1f]+\\z");
}

static BOOL validBytes(id value, NSUInteger limit) {
    return [value isKindOfClass:NSData.class] && [value length] && [value length] <= limit;
}

static NSDictionary *credentialResult(id value, BOOL registering, NSSet<NSData *> *allowed) {
    NSMutableDictionary *response = [NSMutableDictionary dictionary];
    if (registering && [value isKindOfClass:ASAuthorizationPlatformPublicKeyCredentialRegistration.class]) {
        ASAuthorizationPlatformPublicKeyCredentialRegistration *registration = value;
        if (!validBytes(registration.rawAttestationObject, 1024 * 1024)) return nil;
        response[@"attestationObject"] = encodeURL(registration.rawAttestationObject);
    } else if (!registering && [value isKindOfClass:ASAuthorizationPlatformPublicKeyCredentialAssertion.class]) {
        ASAuthorizationPlatformPublicKeyCredentialAssertion *assertion = value;
        if (!validBytes(assertion.rawAuthenticatorData, 65536) || !validBytes(assertion.signature, 65536) ||
            (assertion.userID && (![assertion.userID isKindOfClass:NSData.class] || assertion.userID.length > 64)))
            return nil;
        response[@"authenticatorData"] = encodeURL(assertion.rawAuthenticatorData);
        response[@"signature"] = encodeURL(assertion.signature);
        response[@"userHandle"] = assertion.userID.length ? encodeURL(assertion.userID) : (id)NSNull.null;
    } else return nil;
    id<ASPublicKeyCredential> credential = value;
    if (!validBytes(credential.credentialID, 1023) || !validBytes(credential.rawClientDataJSON, 65536) ||
        (allowed.count && ![allowed containsObject:credential.credentialID])) return nil;
    NSString *identifier = encodeURL(credential.credentialID);
    response[@"clientDataJSON"] = encodeURL(credential.rawClientDataJSON);
    return @{@"id":identifier, @"rawId":identifier, @"type":@"public-key",
             @"clientExtensionResults":@{}, @"response":[response copy]};
}

static void passkeys(NSString *op, NSDictionary *args, SurfaceCompletion done) {
    if (authorization) { done(nil, @"busy"); return; }
    BOOL registering = [op isEqualToString:@"register"];
    if (!registering && ![op isEqualToString:@"authenticate"]) { done(nil, @"unknown_operation"); return; }
    NSDictionary *rp = [args[@"rp"] isKindOfClass:NSDictionary.class] ? args[@"rp"] : nil;
    NSString *domain = registering ? rp[@"id"] : args[@"rpId"];
    NSData *challenge = decodeURL(args[@"challenge"], 1024);
    if (!validDomain(domain) || challenge.length < 16) { done(nil, @"invalid_request"); return; }
    NSString *reason = registering ? @"registration_failed" : @"authentication_failed";
    @try {
        ASAuthorizationPlatformPublicKeyCredentialProvider *provider =
            [[ASAuthorizationPlatformPublicKeyCredentialProvider alloc] initWithRelyingPartyIdentifier:domain];
        ASAuthorizationRequest *request;
        NSMutableSet<NSData *> *ids = [NSMutableSet set];
        if (registering) {
            NSDictionary *user = [args[@"user"] isKindOfClass:NSDictionary.class] ? args[@"user"] : nil;
            NSData *handle = decodeURL(user[@"id"], 64);
            if (!handle.length || !displayField(user[@"name"]) || !displayField(user[@"displayName"]) ||
                !displayField(rp[@"name"])) { done(nil, @"invalid_request"); return; }
            ASAuthorizationPlatformPublicKeyCredentialRegistrationRequest *create =
                [provider createCredentialRegistrationRequestWithChallenge:challenge name:user[@"name"] userID:handle];
            create.displayName = user[@"displayName"];
            create.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired;
            request = create;
        } else {
            NSArray *entries = args[@"allowCredentials"];
            if (![entries isKindOfClass:NSArray.class] || entries.count > 64) { done(nil, @"invalid_request"); return; }
            NSMutableArray *allowed = [NSMutableArray array];
            for (NSDictionary *item in entries) {
                NSData *identifier = [item isKindOfClass:NSDictionary.class] ? decodeURL(item[@"id"], 1023) : nil;
                if (!identifier.length || ![item[@"type"] isEqual:@"public-key"]) { done(nil, @"invalid_request"); return; }
                [ids addObject:identifier];
                [allowed addObject:[[ASAuthorizationPlatformPublicKeyCredentialDescriptor alloc] initWithCredentialID:identifier]];
            }
            ASAuthorizationPlatformPublicKeyCredentialAssertionRequest *get =
                [provider createCredentialAssertionRequestWithChallenge:challenge];
            get.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreferenceRequired;
            if (allowed.count) get.allowedCredentials = allowed;
            request = get;
        }
        surfaceAuthorize(request, reason, done, ^NSDictionary *(id value) {
            return credentialResult(value, registering, ids);
        });
    } @catch (NSException *exception) {
        done(nil, reason);
    }
}
