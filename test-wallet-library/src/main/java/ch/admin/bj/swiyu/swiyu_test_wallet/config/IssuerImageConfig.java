package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtKeyGenerator;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@Getter
@Setter
@ConfigurationProperties("application.issuer")
// Each field maps to an independently configured issuer or verifier image property.
public class IssuerImageConfig {

    private String baseImage = "ghcr.io/swiyu-admin-ch/swiyu-issuer";
    private String imageTag = "latest";

    private String surname = "default";
    private boolean enforceDpop;
    private boolean signedMetadata;
    private boolean enableJwtAuth;
    private boolean encryptionEnforce;
    private boolean enableHsm;
    private boolean multipleSigningKeys;
    private boolean allowRefreshTokenRotation = true;
    private Boolean enableSuspendedRenewal;
    private long trustRegistryMaxCacheSize;
    private long trustRegistryMaxCacheTtlSeconds;
    private long trustRegistryClockSkewBufferSeconds = 60;

    // The product protects both interfaces by default (opt-out). Null leaves the variable unset to exercise that default.
    private Boolean managementOauthEnabled = false;
    private Boolean monitoringOauthEnabled = false;

    private String hsmUser = "admin";
    private String hsmPassword = "password";
    private String hsmUserPin = "1234";
    private String hsmKeyId = "01";
    private String hsmKeyPin = "1234";
    private String hsmStatusKeyId = "02";
    private String hsmStatusKeyPin = "1234";

    private JwtKeyGenerator jwtKeyGenerator;

    private String mockServerUri;
    private String swiyuPartnerId;
    private String issuerServiceUrl;
    private String issuerRegistryEntry;
    private String issuerDid;
    private String issuerDidLog;
    private String issuerAssertKeyId;
    private String issuerAuthKeyId;
    private String issuerAssertKeyPemString;
    private String issuerAuthKeyPemString;

    public String getDbSchema() {
        return String.format("%s_%s", DBContainerConfig.ISSUER_DB_SCHEMA, getSurname());
    }

    public String getNetworkAlias() {
        return String.format("swiyu_issuer_%s", getSurname());
    }

    public JwtKeyGenerator getJwtKeyGenerator() {
        if (enableJwtAuth && jwtKeyGenerator == null) {
            jwtKeyGenerator = new JwtKeyGenerator("test-key-1");
        }
        return jwtKeyGenerator;
    }
}
