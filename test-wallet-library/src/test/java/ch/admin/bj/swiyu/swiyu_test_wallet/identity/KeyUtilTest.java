package ch.admin.bj.swiyu.swiyu_test_wallet.identity;

import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.KeyType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyUtilTest {

    @Test
    void publicJwk_whenKeyIsP256_thenPreservesPublicPoint() throws Exception {
        final var publicKey = (ECPublicKey) KeyUtil.generateEC256KeyPair().getPublic();

        final var jwk = KeyUtil.createPublicJwk(publicKey).toECKey();

        assertThat(jwk.getKeyType())
                .isEqualTo(KeyType.EC);
        assertThat(jwk.getCurve())
                .isEqualTo(Curve.P_256);
        assertThat(jwk.isPrivate())
                .isFalse();
        assertThat(jwk.toECPublicKey().getW())
                .isEqualTo(publicKey.getW());
    }

    @ParameterizedTest(name = "provider: {0}")
    @MethodSource("ed25519Providers")
    void publicJwk_whenKeyIsEd25519_thenMatchesTheRfc8037PublicKey(final Provider provider) throws Exception {
        // RFC 8037 Appendix A.2 public key encoded as X.509 SubjectPublicKeyInfo.
        final byte[] encoded = HexFormat.of().parseHex(
                "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        final var keyFactory = KeyFactory.getInstance("Ed25519", provider);
        final var publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(encoded));

        final var jwk = KeyUtil.createPublicJwk(publicKey).toOctetKeyPair();

        assertThat(jwk.getKeyType())
                .isEqualTo(KeyType.OKP);
        assertThat(jwk.getCurve())
                .isEqualTo(Curve.Ed25519);
        assertThat(jwk.getX().toString())
                .isEqualTo("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        assertThat(jwk.isPrivate())
                .isFalse();
    }

    private static Stream<Provider> ed25519Providers() {
        return Stream.of(Security.getProvider("SunEC"), BouncyCastleProviderSingleton.getInstance());
    }

    @Test
    void publicJwk_whenKeyUsesAnUnsupportedCurve_thenRejectsIt() throws Exception {
        final var ecGenerator = KeyPairGenerator.getInstance("EC");
        ecGenerator.initialize(new ECGenParameterSpec("secp384r1"));
        final var p384 = ecGenerator.generateKeyPair().getPublic();
        final var ed448 = KeyPairGenerator.getInstance("Ed448").generateKeyPair().getPublic();

        assertThatThrownBy(() -> KeyUtil.createPublicJwk(p384))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyUtil.createPublicJwk(ed448))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
