package ch.admin.bj.swiyu.swiyu_test_wallet.environment;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.VerifierImageConfig;

public enum VerifierVariant {
    DEFAULT("default", false),
    AUDIT_DEFAULTS("audit_defaults", false),
    AUDIT_DISABLED("audit_disabled", false),
    AUDIT_VP_TOKEN_ONLY("audit_vp_token_only", false),
    AUDIT_EVALUATION_ONLY("audit_evaluation_only", false),
    NO_STATIC_DID("no_static_did", false),
    CACHED("cached", false),
    STATUS_LIST_CACHED("status_list_cached", false),
    HSM("hsm", true),
    MANAGEMENT_KEYCLOAK("management_keycloak", false),
    MANAGEMENT_OAUTH("management_oauth", false),
    SHORT_LIVED_REQUEST_OBJECT("short_lived_request_object", false),
    REJECT_SUSPENDED("reject_suspended", false),
    MULTI_SIGNING_KEYS("multi_signing_keys", false);

    private static final long CACHED_TRUST_REGISTRY_MAX_CACHE_SIZE = 1_000;
    private static final long CACHED_TRUST_REGISTRY_MAX_CACHE_TTL_SECONDS = 3;
    private static final long CACHED_JWK_CACHE_TTL_MILLIS = 2_000;
    private static final long CACHED_TRUST_STATEMENT_CACHE_TTL_MILLIS = 3_000;
    // Must outlive two presentations on a slow runner and the 8-second token of VerifierStatusListCacheLifecycleE2ETest.
    private static final long STATUS_LIST_CACHE_TTL_MILLIS = 15_000;
    public static final int SHORT_LIVED_REQUEST_OBJECT_TTL_SECONDS = 2;

    private final String surname;
    private final boolean hsm;

    VerifierVariant(final String surname, final boolean hsm) {
        this.surname = surname;
        this.hsm = hsm;
    }

    public boolean requiresHsm() {
        return hsm;
    }

    public boolean requiresKeycloak() {
        return this == MANAGEMENT_KEYCLOAK;
    }

    public VerifierImageConfig imageConfig(final VerifierImageConfig template) {
        final VerifierImageConfig config = copy(template);
        config.setSurname(surname);
        config.setEnableHsm(hsm);
        configureAuditInformation(config);
        if (requiresKeycloak() || this == MANAGEMENT_OAUTH) {
            config.setManagementOauthEnabled(null);
            config.setMonitoringOauthEnabled(null);
        }
        switch (this) {
            case NO_STATIC_DID -> config.setOmitStaticVerifierDid(true);
            case CACHED -> {
                config.setTrustRegistryMaxCacheSize(CACHED_TRUST_REGISTRY_MAX_CACHE_SIZE);
                config.setTrustRegistryMaxCacheTtlSeconds(CACHED_TRUST_REGISTRY_MAX_CACHE_TTL_SECONDS);
                config.setJwkCacheTtlMillis(CACHED_JWK_CACHE_TTL_MILLIS);
                config.setTrustStatementCacheTtlMillis(CACHED_TRUST_STATEMENT_CACHE_TTL_MILLIS);
            }
            case SHORT_LIVED_REQUEST_OBJECT -> config.setRequestObjectTtlSeconds(SHORT_LIVED_REQUEST_OBJECT_TTL_SECONDS);
            case STATUS_LIST_CACHED -> {
                // This product environment variable also controls the status-list cache capacity.
                config.setTrustRegistryMaxCacheSize(CACHED_TRUST_REGISTRY_MAX_CACHE_SIZE);
                config.setStatusListCacheTtlMillis(STATUS_LIST_CACHE_TTL_MILLIS);
            }
            case REJECT_SUSPENDED -> config.setRejectSuspendedCredentials(true);
            case MULTI_SIGNING_KEYS -> config.setMultipleSigningKeys(true);
            default -> { }
        }
        return config;
    }

    private void configureAuditInformation(final VerifierImageConfig config) {
        switch (this) {
            case AUDIT_DEFAULTS -> {
                config.setAuditVpTokenEnabled(null);
                config.setAuditCredentialSubjectDataEnabled(null);
                config.setAuditCredentialEvaluationEnabled(null);
            }
            case AUDIT_DISABLED, AUDIT_VP_TOKEN_ONLY, AUDIT_EVALUATION_ONLY -> {
                config.setAuditVpTokenEnabled(this == AUDIT_VP_TOKEN_ONLY);
                config.setAuditCredentialSubjectDataEnabled(false);
                config.setAuditCredentialEvaluationEnabled(this == AUDIT_EVALUATION_ONLY);
            }
            default -> { }
        }
    }

    private static VerifierImageConfig copy(final VerifierImageConfig source) {
        final VerifierImageConfig target = new VerifierImageConfig();
        target.setBaseImage(source.getBaseImage());
        target.setImageTag(source.getImageTag());
        target.setSwiyuPartnerId(source.getSwiyuPartnerId());
        target.setSurname(source.getSurname());
        target.setEnableHsm(source.isEnableHsm());
        target.setMultipleSigningKeys(source.isMultipleSigningKeys());
        target.setOmitStaticVerifierDid(source.isOmitStaticVerifierDid());
        target.setTrustRegistryMaxCacheSize(source.getTrustRegistryMaxCacheSize());
        target.setTrustRegistryMaxCacheTtlSeconds(source.getTrustRegistryMaxCacheTtlSeconds());
        target.setJwkCacheTtlMillis(source.getJwkCacheTtlMillis());
        target.setTrustStatementCacheTtlMillis(source.getTrustStatementCacheTtlMillis());
        target.setStatusListCacheTtlMillis(source.getStatusListCacheTtlMillis());
        target.setRequestObjectTtlSeconds(source.getRequestObjectTtlSeconds());
        target.setRejectSuspendedCredentials(source.isRejectSuspendedCredentials());
        target.setAuditVpTokenEnabled(source.getAuditVpTokenEnabled());
        target.setAuditCredentialSubjectDataEnabled(source.getAuditCredentialSubjectDataEnabled());
        target.setAuditCredentialEvaluationEnabled(source.getAuditCredentialEvaluationEnabled());
        target.setManagementOauthEnabled(source.getManagementOauthEnabled());
        target.setMonitoringOauthEnabled(source.getMonitoringOauthEnabled());
        target.setHsmUser(source.getHsmUser());
        target.setHsmPassword(source.getHsmPassword());
        target.setHsmUserPin(source.getHsmUserPin());
        target.setHsmKeyId(source.getHsmKeyId());
        target.setHsmKeyPin(source.getHsmKeyPin());
        return target;
    }
}
