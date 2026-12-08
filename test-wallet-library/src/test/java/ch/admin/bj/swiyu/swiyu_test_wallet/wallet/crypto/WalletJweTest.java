package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import ch.admin.bj.swiyu.gen.verifier.model.JWKSet;
import ch.admin.bj.swiyu.gen.verifier.model.JsonWebKey;
import ch.admin.bj.swiyu.gen.verifier.model.OpenidClientMetadataDto;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ch.admin.bj.swiyu.jweutil.JweDecryptionLimits;
import ch.admin.bj.swiyu.jweutil.JweUtil;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Specification: OID4VP 1.0 §8.3.1 (`direct_post.jwt`), Swiss verification profile (ECDH-ES, P-256, A256GCM; Deflate when
 * zipping is possible). The Verifier decrypts with {@link JweUtil}, which is used here as the reference for "the
 * Verifier can read this".
 */
class WalletJweTest {

    private static final String PAYLOAD = "{\"vp_token\":{\"credential_query\":[\"eyJ...~eyJ...\"]},\"state\":\"s-123\"}";

    private ECKey verifierKey;

    @BeforeEach
    void setUp() throws JOSEException {
        verifierKey = new ECKeyGenerator(Curve.P_256).keyID("verifier-key-1").generate();
    }

    @Test
    void encrypt_whenCalled_thenUsesTheAlgorithmsOfTheSwissProfileAndTheRecipientKeyId() throws Exception {
        final JWEObject jwe = JWEObject.parse(WalletJwe.encrypt(PAYLOAD, verifierKey.toPublicJWK()));

        assertThat(jwe.getHeader().getAlgorithm().getName())
                .isEqualTo("ECDH-ES");
        assertThat(jwe.getHeader().getEncryptionMethod().getName())
                .isEqualTo("A256GCM");
        assertThat(jwe.getHeader().getCompressionAlgorithm().getName())
                .isEqualTo("DEF");
        assertThat(jwe.getHeader().getKeyID())
                .as("the Verifier picks its decryption key by kid")
                .isEqualTo("verifier-key-1");
    }

    @Test
    void encrypt_whenCalled_thenOnlyTheRecipientCanReadThePayload() throws Exception {
        final String compact = WalletJwe.encrypt(PAYLOAD, verifierKey.toPublicJWK());

        final JWEObject jwe = JWEObject.parse(compact);
        jwe.decrypt(new ECDHDecrypter(verifierKey));
        assertThat(jwe.getPayload().toString())
                .as("independent decryption with Nimbus")
                .isEqualTo(PAYLOAD);
        assertThat(JweUtil.decrypt(compact, verifierKey, JweDecryptionLimits.defaults()))
                .as("reference: the library the Verifier decrypts with")
                .isEqualTo(PAYLOAD);
    }

    @Test
    void encrypt_whenTwoEncryptionsOfTheSamePayload_thenTheCiphertextsDiffer() {
        assertThat(WalletJwe.encrypt(PAYLOAD, verifierKey.toPublicJWK()))
                .isNotEqualTo(WalletJwe.encrypt(PAYLOAD, verifierKey.toPublicJWK()));
    }
    @ParameterizedTest
    @ValueSource(strings = {"A256GCM", "A128GCM"})
    void encryptForVerifier_whenMetadataContainsSeveralKeys_thenUsesCompatibleRecipientAndAdvertisedAlgorithm(
            String enc) throws Exception {
        final var signingKey = new ECKeyGenerator(Curve.P_256).keyID("signing").generate();
        final var metadata = new OpenidClientMetadataDto()
                .jwks(new JWKSet().keys(List.of(metadataKey(signingKey, "ES256", "sig"),
                        metadataKey(verifierKey, "ECDH-ES", "enc"))))
                .encryptedResponseEncValuesSupported(List.of(enc));

        final var jwe = JWEObject.parse(WalletJwe.encryptForVerifier(PAYLOAD, metadata));

        assertThat(jwe.getHeader().getAlgorithm().getName())
                .isEqualTo("ECDH-ES");
        assertThat(jwe.getHeader().getKeyID())
                .isEqualTo(verifierKey.getKeyID());
        assertThat(jwe.getHeader().getEncryptionMethod().getName())
                .isEqualTo(enc);
        jwe.decrypt(new ECDHDecrypter(verifierKey));
        assertThat(jwe.getPayload().toString())
                .isEqualTo(PAYLOAD);
    }

    private static JsonWebKey metadataKey(ECKey key, String alg, String use) {
        return new JsonWebKey().kty("EC").crv("P-256").kid(key.getKeyID()).alg(alg).use(use)
                .x(key.getX().toString()).y(key.getY().toString());
    }
}
