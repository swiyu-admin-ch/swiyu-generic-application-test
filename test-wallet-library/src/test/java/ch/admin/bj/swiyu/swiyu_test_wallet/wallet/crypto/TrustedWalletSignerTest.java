package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto;

import ch.admin.bj.swiyu.swiyu_test_wallet.identity.KeyUtil;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TrustedWalletSignerTest {

    private static final String KID = "did:example:verifier#auth";
    private static final String JWT_TYPE = "oauth-authz-req+jwt";
    private static final String PROFILE = "swiss-profile-verification:1.0.0";

    @ParameterizedTest(name = "{0}")
    @MethodSource("signedDocuments")
    void signedDocument_whenSignedWithTrustedKey_thenVerifies(
            final JWSAlgorithm algorithm, final PublicKey publicKey, final String compactJwt) throws Exception {
        final var trustedSigner = new TrustedWalletSigner(KID, publicKey);
        final var trustedJwkSigner = new TrustedWalletSigner(KID, KeyUtil.createPublicJwk(publicKey));

        assertThat(trustedSigner.verify(compactJwt, JWT_TYPE, PROFILE).getHeader().getAlgorithm())
                .isEqualTo(algorithm);
        assertThat(trustedJwkSigner.verify(compactJwt, JWT_TYPE, PROFILE).serialize())
                .isEqualTo(compactJwt);
        assertThat(trustedSigner.publicKey().isPrivate())
                .isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("signedDocuments")
    void signedDocument_whenTrustedJwkDeclaresAnotherAlgorithm_thenRejectsValidSignature(
            final JWSAlgorithm algorithm, final PublicKey publicKey, final String compactJwt) throws Exception {
        // Given
        final var parameters = KeyUtil.createPublicJwk(publicKey).toJSONObject();
        parameters.put("alg", "ES384");
        final var signer = new TrustedWalletSigner(KID, JWK.parse(parameters));
        assertThat(JdkSignature.verifies(SignedJWT.parse(compactJwt), signer.publicKey()))
                .as("The %s signature is valid before applying the JWK algorithm constraint", algorithm)
                .isTrue();

        // When / Then
        assertThatThrownBy(() -> signer.verify(compactJwt, JWT_TYPE, PROFILE))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("trusted signer");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("signedDocuments")
    void signedDocument_whenKeyIdentifierDoesNotMatchTrust_thenRejects(
            final JWSAlgorithm algorithm, final PublicKey publicKey, final String compactJwt) {
        final var trustedSigner = new TrustedWalletSigner("did:example:verifier#other", publicKey);

        assertThatThrownBy(() -> trustedSigner.verify(compactJwt, JWT_TYPE, PROFILE))
                .as("A valid %s signature does not establish the expected DID key identifier", algorithm)
                .isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("signedDocuments")
    void signedDocument_whenSignatureIsAltered_thenRejects(
            final JWSAlgorithm algorithm, final PublicKey publicKey, final String compactJwt) throws ParseException {
        final var document = SignedJWT.parse(compactJwt);
        final byte[] signature = document.getSignature().decode();
        signature[0] ^= 1;
        final String tampered = compactJwt.substring(0, compactJwt.lastIndexOf('.') + 1) + Base64URL.encode(signature);
        final var trustedSigner = new TrustedWalletSigner(KID, publicKey);

        assertThat(JdkSignature.verifies(SignedJWT.parse(tampered), trustedSigner.publicKey())).isFalse();
        assertThatThrownBy(() -> trustedSigner.verify(tampered, JWT_TYPE, PROFILE))
                .as("Reject a modified %s signature with the correct key identifier", algorithm)
                .isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("signedDocuments")
    void signedDocument_whenSameKidRefersToAnotherKey_thenRejects(
            final JWSAlgorithm algorithm, final PublicKey publicKey, final String compactJwt) throws Exception {
        final var otherEcKey = new ECKeyGenerator(Curve.P_256).generate().toPublicJWK();
        final var otherEdKey = new OctetKeyPairGenerator(Curve.Ed25519).generate().toPublicJWK();

        assertThat(JdkSignature.verifies(SignedJWT.parse(compactJwt), otherEcKey)).isFalse();
        assertThat(JdkSignature.verifies(SignedJWT.parse(compactJwt), otherEdKey)).isFalse();
        assertThatThrownBy(() -> new TrustedWalletSigner(KID, otherEcKey).verify(compactJwt, JWT_TYPE, PROFILE))
                .as("A different P-256 key cannot verify the %s signature", algorithm)
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new TrustedWalletSigner(KID, otherEdKey).verify(compactJwt, JWT_TYPE, PROFILE))
                .as("A different Ed25519 key cannot verify the %s signature", algorithm)
                .isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest(name = "{0} missing key reference and unexpected protocol headers")
    @ValueSource(strings = {"ES256", "Ed25519"})
    void signedDocument_whenHeadersDoNotIdentifyTheExpectedDocument_thenRejects(final String algorithm)
            throws Exception {
        final var alg = JWSAlgorithm.parse(algorithm);
        final var key = signingKey(alg);
        final var type = new JOSEObjectType(JWT_TYPE);
        final var withoutKid = new JWSHeader.Builder(alg).type(type).customParam("profile_version", PROFILE).build();
        final var withoutType = new JWSHeader.Builder(alg).keyID(KID).customParam("profile_version", PROFILE).build();
        final var withoutProfile = new JWSHeader.Builder(alg).keyID(KID).type(type).build();

        assertRejectedHeader(key, withoutKid);
        assertRejectedHeader(key, withoutType);
        assertRejectedHeader(key, withoutProfile);
    }

    private JWK signingKey(final JWSAlgorithm algorithm) throws JOSEException {
        return JWSAlgorithm.ES256.equals(algorithm)
                ? new ECKeyGenerator(Curve.P_256).generate()
                : new OctetKeyPairGenerator(Curve.Ed25519).generate();
    }

    private void assertRejectedHeader(final JWK key, final JWSHeader header) throws JOSEException {
        final var signer = new TrustedWalletSigner(KID, key);
        final var jwt = new SignedJWT(header, new JWTClaimsSet.Builder().build());
        jwt.sign(JWSAlgorithm.ES256.equals(header.getAlgorithm())
                ? new ECDSASigner(key.toECKey()) : new Ed25519Signer(key.toOctetKeyPair()));
        assertThat(JdkSignature.verifies(jwt, key.toPublicJWK())).isTrue();
        assertThatThrownBy(() -> signer.verify(jwt.serialize(), JWT_TYPE, PROFILE))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void signedDocument_whenExpired_thenRejectsForImmediateUse() throws Exception {
        final var key = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var jwt = document(JWSAlgorithm.Ed25519, Instant.now().minusSeconds(60));
        jwt.sign(new Ed25519Signer(key));
        final var trustedSigner = new TrustedWalletSigner(KID, key.toPublicJWK());

        assertThat(trustedSigner.verifySignature(jwt.serialize(), JWT_TYPE, PROFILE).serialize())
                .isEqualTo(jwt.serialize());
        assertThatThrownBy(() -> trustedSigner.verify(jwt.serialize(), JWT_TYPE, PROFILE))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("Signed document is outside its validity period");
    }

    private static Stream<Arguments> signedDocuments() throws GeneralSecurityException, JOSEException, ParseException {
        final var expiresAt = Instant.now().plusSeconds(60);
        final var ecKey = new ECKeyGenerator(Curve.P_256).generate();
        final var ecDocument = document(JWSAlgorithm.ES256, expiresAt);
        ecDocument.sign(new ECDSASigner(ecKey));

        // Verify the Ed25519 signature with Nimbus independently of the Java provider that created it.
        final var edKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        final var edDocument = document(JWSAlgorithm.Ed25519, expiresAt);
        final var signer = Signature.getInstance("Ed25519");
        signer.initSign(edKey.getPrivate());
        signer.update(edDocument.getSigningInput());
        final var signedEdDocument = new SignedJWT(edDocument.getHeader().toBase64URL(),
                edDocument.getPayload().toBase64URL(), Base64URL.encode(signer.sign()));

        return Stream.of(
                Arguments.of(JWSAlgorithm.ES256, ecKey.toECPublicKey(), ecDocument.serialize()),
                Arguments.of(JWSAlgorithm.Ed25519, edKey.getPublic(), signedEdDocument.serialize())
        );
    }

    private static SignedJWT document(final JWSAlgorithm algorithm, final Instant expiresAt) {
        final var header = new JWSHeader.Builder(algorithm)
                .type(new JOSEObjectType(JWT_TYPE))
                .keyID(KID)
                .customParam("profile_version", PROFILE)
                .build();
        return new SignedJWT(header, new JWTClaimsSet.Builder().expirationTime(Date.from(expiresAt)).build());
    }
}
