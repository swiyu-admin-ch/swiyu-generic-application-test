package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import lombok.Builder;
import lombok.Getter;
import lombok.ToString;

import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;

import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil.createDidLog;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.DidLogUtil.getDidFromDidLog;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.createJWKFromKeyPair;
import static ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil.generateEC256KeyPair;

@Getter
@Builder
@ToString
public class TrustConfig {

    private final String trustDid;
    private final String trustDidLog;
    private final String trustAssertKeyId;
    private final String trustAuthKeyId;
    private final String trustAssertKeyPemString;
    private final String trustAuthKeyPemString;
    private final String trustAssertPublicJwk;
    private final String trustEd25519AssertKeyId;
    @ToString.Exclude
    private final OctetKeyPair trustEd25519AssertKey;

    /** The configured trust anchor, independent of the statement's protected header. */
    public JWK assertionPublicKey() {
        if (trustEd25519AssertKey != null) {
            return trustEd25519AssertKey.toPublicJWK();
        }
        try {
            return JWK.parse(trustAssertPublicJwk);
        } catch (ParseException exception) {
            throw new IllegalStateException("Invalid public key for the Trust Registry", exception);
        }
    }

    public static TrustConfig createTrustDid(URI identifierRegistryUrl) {
        KeyPair assertKeys = generateEC256KeyPair();
        KeyPair authKeys = generateEC256KeyPair();

        var assertJwk = createJWKFromKeyPair(assertKeys);

        var didLog = createDidLog((ECPublicKey) authKeys.getPublic(), (ECPublicKey) assertKeys.getPublic(), identifierRegistryUrl);
        var trustDid = getDidFromDidLog(didLog);

        return TrustConfig.builder()
                .trustDid(trustDid)
                .trustDidLog(didLog)
                .trustAssertKeyId(trustDid + "#assert-key-01")
                .trustAuthKeyId(trustDid + "#auth-key-01")
                .trustAssertKeyPemString(KeyUtil.getPrivateKeyPem(assertKeys))
                .trustAuthKeyPemString(KeyUtil.getPrivateKeyPem(authKeys))
                .trustAssertPublicJwk(assertJwk.toPublicJWK().toJSONString())
                .build();
    }
}
