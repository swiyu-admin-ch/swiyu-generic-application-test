package ch.admin.bj.swiyu.swiyu_test_wallet.environment;

import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerImageConfig;

public enum IssuerVariant {
    DEFAULT("default", false, null, null, null, null),
    STRICT("strict", false, true, false, true, false),
    RENEWAL_API_KEY("renewal_api_key", false, true, false, true, false),
    RENEWAL_WEBHOOK_ONLY("renewal_webhook_only", false, true, false, true, false),
    NO_REFRESH_TOKEN_ROTATION("no_refresh_token_rotation", false, true, false, false, false),
    RENEWAL_DEFAULT("renewal_default", false, true, true, false, true),
    RENEWAL_STRICT("renewal_strict", false, true, true, false, true),
    RENEWAL_PERMISSIVE_EXPERIMENTAL("renewal_permissive", false, true, true, false, true),
    SIGNED_METADATA("signed_metadata", false, null, true, null, null),
    CACHED("cached", false, null, true, null, null),
    COMPLETE("complete", false, true, true, false, true),
    OFFER_EXPIRATION("offer_expiration", false, true, true, false, true),
    ENCRYPTION("encryption", false, false, true, false, true),
    HSM("hsm", true, null, true, null, null),
    MANAGEMENT_KEYCLOAK("management_keycloak", false, null, false, false, null),
    MANAGEMENT_OAUTH("management_oauth", false, true, false, false, null),
    MULTI_SIGNING_KEYS("multi_signing_keys", false, null, null, null, null),
    RENEWAL_SIGNING_KEYS("renewal_signing_keys", false, true, true, false, true),
    CRYPTO_AGILITY("crypto_agility", false, null, null, null, null),
    BUSINESS_MULTIPLE_TYPES("business_multiple_types", false, true, true, false, true);

    private static final long CACHED_TRUST_REGISTRY_MAX_CACHE_SIZE = 1_000;
    private static final long CACHED_TRUST_REGISTRY_MAX_CACHE_TTL_SECONDS = 3;
    private static final long CACHED_TRUST_REGISTRY_CLOCK_SKEW_BUFFER_SECONDS = 0;

    private final String surname;
    private final boolean hsm;
    private final Boolean enforceDpop;
    private final Boolean signedMetadata;
    private final Boolean jwtAuth;
    private final Boolean encryptionEnforce;

    IssuerVariant(
            final String surname,
            final boolean hsm,
            final Boolean enforceDpop,
            final Boolean signedMetadata,
            final Boolean jwtAuth,
            final Boolean encryptionEnforce) {
        this.surname = surname;
        this.hsm = hsm;
        this.enforceDpop = enforceDpop;
        this.signedMetadata = signedMetadata;
        this.jwtAuth = jwtAuth;
        this.encryptionEnforce = encryptionEnforce;
    }

    public boolean requiresHsm() {
        return hsm;
    }

    public boolean requiresKeycloak() {
        return this == MANAGEMENT_KEYCLOAK;
    }

    public boolean requiresCryptoAgilityMetadata() {
        return this == CRYPTO_AGILITY;
    }

    public IssuerImageConfig imageConfig(final IssuerImageConfig template) {
        final IssuerImageConfig config = copy(template);
        applyBaseSettings(config);
        applyCachingSettings(config);
        applyFeatureSettings(config, template);
        applySuspendedRenewalPolicy(config);
        return config;
    }

    private void applyBaseSettings(final IssuerImageConfig config) {
        config.setSurname(surname);
        config.setEnableHsm(hsm);
        if (enforceDpop != null) {
            config.setEnforceDpop(enforceDpop);
        }
        if (signedMetadata != null) {
            config.setSignedMetadata(signedMetadata);
        }
        if (jwtAuth != null) {
            config.setEnableJwtAuth(jwtAuth);
        }
        if (encryptionEnforce != null) {
            config.setEncryptionEnforce(encryptionEnforce);
        }
    }

    private void applyCachingSettings(final IssuerImageConfig config) {
        if (this == CACHED) {
            config.setTrustRegistryMaxCacheSize(CACHED_TRUST_REGISTRY_MAX_CACHE_SIZE);
            config.setTrustRegistryMaxCacheTtlSeconds(CACHED_TRUST_REGISTRY_MAX_CACHE_TTL_SECONDS);
            config.setTrustRegistryClockSkewBufferSeconds(CACHED_TRUST_REGISTRY_CLOCK_SKEW_BUFFER_SECONDS);
        }
    }

    private void applyFeatureSettings(final IssuerImageConfig config, final IssuerImageConfig template) {
        config.setMultipleSigningKeys(template.isMultipleSigningKeys()
                || this == MULTI_SIGNING_KEYS || this == RENEWAL_SIGNING_KEYS);
        if (this == NO_REFRESH_TOKEN_ROTATION) {
            config.setAllowRefreshTokenRotation(false);
        }
        if (requiresKeycloak() || this == MANAGEMENT_OAUTH) {
            config.setManagementOauthEnabled(null);
            config.setMonitoringOauthEnabled(null);
        }
    }

    private void applySuspendedRenewalPolicy(final IssuerImageConfig config) {
        if (this == RENEWAL_DEFAULT) {
            config.setEnableSuspendedRenewal(null);
        } else if (this == RENEWAL_STRICT) {
            config.setEnableSuspendedRenewal(false);
        } else if (this == RENEWAL_PERMISSIVE_EXPERIMENTAL) {
            config.setEnableSuspendedRenewal(true);
        }
    }

    private static IssuerImageConfig copy(final IssuerImageConfig source) {
        final IssuerImageConfig target = new IssuerImageConfig();
        target.setBaseImage(source.getBaseImage());
        target.setImageTag(source.getImageTag());
        target.setSurname(source.getSurname());
        target.setEnforceDpop(source.isEnforceDpop());
        target.setSignedMetadata(source.isSignedMetadata());
        target.setEnableJwtAuth(source.isEnableJwtAuth());
        target.setEncryptionEnforce(source.isEncryptionEnforce());
        target.setEnableHsm(source.isEnableHsm());
        target.setAllowRefreshTokenRotation(source.isAllowRefreshTokenRotation());
        target.setEnableSuspendedRenewal(source.getEnableSuspendedRenewal());
        target.setTrustRegistryMaxCacheSize(source.getTrustRegistryMaxCacheSize());
        target.setTrustRegistryMaxCacheTtlSeconds(source.getTrustRegistryMaxCacheTtlSeconds());
        target.setTrustRegistryClockSkewBufferSeconds(source.getTrustRegistryClockSkewBufferSeconds());
        target.setManagementOauthEnabled(source.getManagementOauthEnabled());
        target.setMonitoringOauthEnabled(source.getMonitoringOauthEnabled());
        target.setHsmUser(source.getHsmUser());
        target.setHsmPassword(source.getHsmPassword());
        target.setHsmUserPin(source.getHsmUserPin());
        target.setHsmKeyId(source.getHsmKeyId());
        target.setHsmKeyPin(source.getHsmKeyPin());
        target.setHsmStatusKeyId(source.getHsmStatusKeyId());
        target.setHsmStatusKeyPin(source.getHsmStatusKeyPin());
        return target;
    }
}
