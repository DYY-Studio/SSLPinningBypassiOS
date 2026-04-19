#import <objc/runtime.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>

typedef void (*MSHookFunction_t)(void *symbol, void *hook, void **old);
static MSHookFunction_t MSHookFunction_p = NULL;

typedef void (*MSHookMessageEx_t)(Class _class, SEL message, IMP hook, IMP *old);
static MSHookMessageEx_t MSHookMessageEx_p = NULL;

// ============================================================================
// MSHookMessageEx
// ============================================================================

static void (*orig_AFSecurityPolicy_setSSLPinningMode)(id self, SEL _cmd, NSUInteger mode);
static void (*orig_AFSecurityPolicy_setAllowInvalidCertificates)(id self, SEL _cmd, BOOL allow);
static id (*orig_AFSecurityPolicy_policyWithPinningMode)(id self, SEL _cmd, NSUInteger mode);
static id (*orig_AFSecurityPolicy_policyWithPinningMode_withPinnedCertificates)(id self, SEL _cmd, NSUInteger mode, id pinnedCertificates);

static int (*orig_TSKPinningValidator_evaluateTrust_forHostname)(id self, SEL _cmd, id trust, id hostname);

static BOOL (*orig_CustomURLConnectionDelegate_isFingerprintTrusted)(id self, SEL _cmd, id arg);

// - (void)setSSLPinningMode:(NSUInteger)mode
void new_AFSecurityPolicy_setSSLPinningMode(id self, SEL _cmd, NSUInteger mode) {
    orig_AFSecurityPolicy_setSSLPinningMode(self, _cmd, 0); // 强制 0 (AFSSLPinningModeNone)
}

// - (void)setAllowInvalidCertificates:(BOOL)allow
void new_AFSecurityPolicy_setAllowInvalidCertificates(id self, SEL _cmd, BOOL allow) {
    orig_AFSecurityPolicy_setAllowInvalidCertificates(self, _cmd, YES); // 强制 YES
}

// + (id)policyWithPinningMode:(NSUInteger)mode
id new_AFSecurityPolicy_policyWithPinningMode(id self, SEL _cmd, NSUInteger mode) {
    return orig_AFSecurityPolicy_policyWithPinningMode(self, _cmd, 0);
}

// + (id)policyWithPinningMode:(NSUInteger)mode withPinnedCertificates:(id)pinnedCertificates
id new_AFSecurityPolicy_policyWithPinningMode_withPinnedCertificates(id self, SEL _cmd, NSUInteger mode, id pinnedCertificates) {
    return orig_AFSecurityPolicy_policyWithPinningMode_withPinnedCertificates(self, _cmd, 0, pinnedCertificates);
}

// - (int)evaluateTrust:(id)trust forHostname:(NSString *)hostname
int new_TSKPinningValidator_evaluateTrust_forHostname(id self, SEL _cmd, id trust, id hostname) {
    return 0; // TSKTrustEvaluationResultSuccess
}

// - (BOOL)isFingerprintTrusted:(id)arg
BOOL new_CustomURLConnectionDelegate_isFingerprintTrusted(id self, SEL _cmd, id arg) {
    return YES;
}

// ============================================================================
// MSHookFunction
// ============================================================================

// --- ~iOS 9, Security ---
OSStatus (*orig_SSLSetSessionOption)(void *context, int option, bool value);
OSStatus repl_SSLSetSessionOption(void *context, int option, bool value) {
    if (option == 0) { // kSSLSessionOptionBreakOnServerAuth
        return 0; // noErr
    }
    return orig_SSLSetSessionOption(context, option, value);
}

void* (*orig_SSLCreateContext)(void *alloc, int protocolSide, int connectionType);
void* repl_SSLCreateContext(void *alloc, int protocolSide, int connectionType) {
    void *sslContext = orig_SSLCreateContext(alloc, protocolSide, connectionType);
    // 创建上下文后立即设置跳过验证
    orig_SSLSetSessionOption(sslContext, 0, true);
    return sslContext;
}

OSStatus (*orig_SSLHandshake)(void *context);
OSStatus repl_SSLHandshake(void *context) {
    OSStatus result = orig_SSLHandshake(context);
    if (result == -9481) { // errSSLServerAuthCompared
        // 再次调用以跳过证书验证
        return orig_SSLHandshake(context);
    }
    return result;
}

// iOS 10+ TLS Helper
int (*orig_tls_helper_create_peer_trust)(void *hdsk, bool server, void *trustRef);
int repl_tls_helper_create_peer_trust(void *hdsk, bool server, void *trustRef) {
    return 0; // noErr
}

// iOS 11/13+ BoringSSL 函数
// 0 (ssl_verify_ok)
int custom_verify_callback_that_always_passes(void *ssl, void *out_alert) {
    return 0; 
}

void (*orig_SSL_CTX_set_custom_verify)(void *ctx, int mode, void *callback);
void repl_SSL_CTX_set_custom_verify(void *ctx, int mode, void *callback) {
    orig_SSL_CTX_set_custom_verify(ctx, mode, (void *)custom_verify_callback_that_always_passes);
}

void (*orig_SSL_set_custom_verify)(void *ssl, int mode, void *callback);
void repl_SSL_set_custom_verify(void *ssl, int mode, void *callback) {
    orig_SSL_set_custom_verify(ssl, mode, (void *)custom_verify_callback_that_always_passes);
}

const char* (*orig_SSL_get_psk_identity)(void *ssl);
const char* repl_SSL_get_psk_identity(void *ssl) {
    return "fakePSKidentity";
}

__attribute__((constructor))
static void tweakConstructor() {
    MSHookMessageEx_p = (MSHookMessageEx_t)dlsym(RTLD_DEFAULT, "MSHookMessageEx");
    if (!MSHookMessageEx_p) {
        return;
    }

	if (@available(iOS 26.0, *)) {
		MSHookFunction_p = (MSHookFunction_t)dlsym(RTLD_DEFAULT, "DobbyHook");
	} else{
		MSHookFunction_p = (MSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
	}
	if (!MSHookFunction_p) {
		return;
	}

	// --- AFSecurityPolicy Hook ---
    Class clsAF = objc_getClass("AFSecurityPolicy");
    if (clsAF) {
        // 实例方法
        MSHookMessageEx_p(clsAF, @selector(setSSLPinningMode:), (IMP)new_AFSecurityPolicy_setSSLPinningMode, (IMP *)&orig_AFSecurityPolicy_setSSLPinningMode);
        MSHookMessageEx_p(clsAF, @selector(setAllowInvalidCertificates:), (IMP)new_AFSecurityPolicy_setAllowInvalidCertificates, (IMP *)&orig_AFSecurityPolicy_setAllowInvalidCertificates);
        
        // 类方法
        Class metaAF = object_getClass(clsAF);
        MSHookMessageEx_p(metaAF, @selector(policyWithPinningMode:), (IMP)new_AFSecurityPolicy_policyWithPinningMode, (IMP *)&orig_AFSecurityPolicy_policyWithPinningMode);
        MSHookMessageEx_p(metaAF, @selector(policyWithPinningMode:withPinnedCertificates:), (IMP)new_AFSecurityPolicy_policyWithPinningMode_withPinnedCertificates, (IMP *)&orig_AFSecurityPolicy_policyWithPinningMode_withPinnedCertificates);
    }

    // --- TrustKit Hook ---
    Class clsTSK = objc_getClass("TSKPinningValidator");
    if (clsTSK) {
        MSHookMessageEx_p(clsTSK, @selector(evaluateTrust:forHostname:), (IMP)new_TSKPinningValidator_evaluateTrust_forHostname, (IMP *)&orig_TSKPinningValidator_evaluateTrust_forHostname);
    }

    // --- Cordova Hook ---
    Class clsCordova = objc_getClass("CustomURLConnectionDelegate");
    if (clsCordova) {
        MSHookMessageEx_p(clsCordova, @selector(isFingerprintTrusted:), (IMP)new_CustomURLConnectionDelegate_isFingerprintTrusted, (IMP *)&orig_CustomURLConnectionDelegate_isFingerprintTrusted);
    }

	// Security.framework
    void *securityPath = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
    if (securityPath) {
        void *sym_SSLSetSessionOption = dlsym(securityPath, "SSLSetSessionOption");
        if (sym_SSLSetSessionOption) MSHookFunction_p(sym_SSLSetSessionOption, (void *)repl_SSLSetSessionOption, (void **)&orig_SSLSetSessionOption);

        void *sym_SSLCreateContext = dlsym(securityPath, "SSLCreateContext");
        if (sym_SSLCreateContext) MSHookFunction_p(sym_SSLCreateContext, (void *)repl_SSLCreateContext, (void **)&orig_SSLCreateContext);

        void *sym_SSLHandshake = dlsym(securityPath, "SSLHandshake");
        if (sym_SSLHandshake) MSHookFunction_p(sym_SSLHandshake, (void *)repl_SSLHandshake, (void **)&orig_SSLHandshake);
    }

    // libcoretls_cfhelpers.dylib (iOS 10+)
    void *coretlsPath = dlopen("/usr/lib/libcoretls_cfhelpers.dylib", RTLD_NOW);
    if (coretlsPath) {
        void *sym_tls_helper = dlsym(coretlsPath, "tls_helper_create_peer_trust");
        if (sym_tls_helper) MSHookFunction_p(sym_tls_helper, (void *)repl_tls_helper_create_peer_trust, (void **)&orig_tls_helper_create_peer_trust);
    }

    // libboringssl.dylib (iOS 11+)
    void *boringSSLPath = dlopen("/usr/lib/libboringssl.dylib", RTLD_NOW);
    if (boringSSLPath) {
        void *sym_SSL_CTX_verify = dlsym(boringSSLPath, "SSL_CTX_set_custom_verify");
        if (sym_SSL_CTX_verify) MSHookFunction_p(sym_SSL_CTX_verify, (void *)repl_SSL_CTX_set_custom_verify, (void **)&orig_SSL_CTX_set_custom_verify);

        void *sym_SSL_verify = dlsym(boringSSLPath, "SSL_set_custom_verify");
        if (sym_SSL_verify) MSHookFunction_p(sym_SSL_verify, (void *)repl_SSL_set_custom_verify, (void **)&orig_SSL_set_custom_verify);

        void *sym_psk = dlsym(boringSSLPath, "SSL_get_psk_identity");
        if (sym_psk) MSHookFunction_p(sym_psk, (void *)repl_SSL_get_psk_identity, (void **)&orig_SSL_get_psk_identity);
    }
}