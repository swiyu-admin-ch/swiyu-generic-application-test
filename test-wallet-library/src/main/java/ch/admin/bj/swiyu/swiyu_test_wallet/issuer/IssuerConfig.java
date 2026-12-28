package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.HsmExportedKeyLoader;
import lombok.Builder;
import lombok.Data;

import java.net.URI;
import java.security.KeyPair;
import java.util.List;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil.createDidLog;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil.getDidFromDidLog;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.generateEC256KeyPair;

@Builder
@Data
public class IssuerConfig {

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

    private KeyPair keyPair;

    @Builder.Default
    private List<IssuerConfig> additionalSigningIdentities = List.of();

    public static IssuerConfig createIssuerConfig(final URI identifierRegistryUrl,
                                                  final boolean enableHsm,
                                                  final String hsmTokenDir) {

        KeyPair assertKeys;
        KeyPair authKeys;

        if (enableHsm && hsmTokenDir != null) {
            assertKeys = HsmExportedKeyLoader.loadHsmResourceKeyPair("01");
            authKeys = HsmExportedKeyLoader.loadHsmResourceKeyPair("02");
        } else {
            assertKeys = generateEC256KeyPair();
            authKeys = generateEC256KeyPair();
        }

        return createIssuerConfig(identifierRegistryUrl, authKeys, assertKeys);
    }

    public static IssuerConfig createIssuerConfig(final URI identifierRegistryUrl,
                                                  final KeyPair authKeys,
                                                  final KeyPair assertKeys) {
        var didLog = createDidLog(KeyUtil.createPublicJwk(authKeys.getPublic()),
                KeyUtil.createPublicJwk(assertKeys.getPublic()), identifierRegistryUrl);
        var issuerDid = getDidFromDidLog(didLog);

        String assertKeyPem = KeyUtil.getPrivateKeyPem(assertKeys);
        String authKeyPem = KeyUtil.getPrivateKeyPem(authKeys);

        return IssuerConfig.builder()
                .swiyuPartnerId(UUID.randomUUID().toString())
                .issuerRegistryEntry(identifierRegistryUrl.toString())
                .issuerDid(issuerDid)
                .issuerDidLog(didLog)
                .mockServerUri(String.format("http://%s", MockServices.MOCKSERVER_HOST))
                .issuerAssertKeyId(issuerDid + "#assert-key-01")
                .issuerAuthKeyId(issuerDid + "#auth-key-01")
                .issuerAssertKeyPemString(assertKeyPem)
                .issuerAuthKeyPemString(authKeyPem)
                .keyPair(assertKeys)
                .build();
    }
}
