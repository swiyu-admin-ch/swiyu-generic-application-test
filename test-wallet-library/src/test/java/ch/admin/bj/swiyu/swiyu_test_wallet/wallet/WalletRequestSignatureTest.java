package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class WalletRequestSignatureTest {

    private static final String KID = "did:example:verifier#auth";
    private static final String CLIENT_ID = "decentralized_identifier:did:example:verifier";
    private static final String DEEPLINK = "swiyu-verify://?request_uri=https%3A%2F%2Fverifier.example%2Frequest&client_id=";
    private static final MediaType SIGNED_REQUEST = MediaType.valueOf("application/oauth-authz-req+jwt");

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final Wallet wallet = new Wallet(builder.build(), null, new ServiceLocationContext("localhost", "8443"));

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "Ed25519"})
    void requestObject_whenSignedByPublishedKey_thenWalletAcceptsDirectPost(String algorithm) throws JOSEException {
        final var key = generateKey(algorithm);
        publish(key);
        serve(signedRequest(key, CLIENT_ID), SIGNED_REQUEST);

        final var request = wallet.getVerificationRequestObject(DEEPLINK + CLIENT_ID);

        assertThat(request.getClientId())
                .isEqualTo(CLIENT_ID);
        assertThat(request.getNonce())
                .isEqualTo("request-nonce");
        server.verify();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "Ed25519"})
    void requestObject_whenSignatureDoesNotMatchPublishedKey_thenWalletRejectsBothFormats(String algorithm)
            throws JOSEException {
        publish(generateKey(algorithm));
        final var request = signedRequest(generateKey(algorithm), CLIENT_ID);
        serve(request, SIGNED_REQUEST);
        serve(request, SIGNED_REQUEST);

        assertThatThrownBy(() -> wallet.getVerificationRequestObject(DEEPLINK + CLIENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("trusted signer");
        assertThatThrownBy(() -> wallet.getVerificationDetailSigned(DEEPLINK + CLIENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("trusted signer");
        server.verify();
    }

    @ParameterizedTest
    @CsvSource({
            "decentralized_identifier:did:example:verifier, decentralized_identifier:did:example:other",
            "decentralized_identifier:did:example:other, decentralized_identifier:did:example:other"
    })
    void requestObject_whenSignedClientIdDiffersFromLinkOrSigner_thenWalletRejectsRequest(
            String signedClientId, String outerClientId) throws JOSEException {
        final var key = generateKey("ES256");
        publish(key);
        serve(signedRequest(key, signedClientId), SIGNED_REQUEST);

        assertThatThrownBy(() -> wallet.getVerificationRequestObject(DEEPLINK + outerClientId))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("client identifier");
        server.verify();
    }

    @Test
    void requestObject_whenUnsigned_thenWalletRejectsRequest() {
        serve("{}", MediaType.APPLICATION_JSON);

        assertThatThrownBy(() -> wallet.getVerificationRequestObject(DEEPLINK + CLIENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("signed Request Object");
        server.verify();
    }

    @Test
    void requestObject_whenNoResolverConfigured_thenWalletRejectsRequest() throws JOSEException {
        serve(signedRequest(generateKey("ES256"), CLIENT_ID), SIGNED_REQUEST);

        assertThatThrownBy(() -> wallet.getVerificationRequestObject(DEEPLINK + CLIENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No trusted Verifier key");
        server.verify();
    }

    @Test
    void requestObject_whenEd25519VerifierRequiresEs256Presentations_thenValidRequestIsAccepted()
            throws JOSEException {
        // Given
        final var key = generateKey("Ed25519");
        publish(key);
        final var format = Map.of("sd-jwt_alg_values", List.of("ES256"), "kb-jwt_alg_values", List.of("ES256"));
        final var metadata = Map.of("vp_formats_supported", Map.of("dc+sd-jwt", format));
        serve(signedRequest(key, CLIENT_ID, metadata), SIGNED_REQUEST);

        // When
        final var request = wallet.getVerificationRequestObject(DEEPLINK + CLIENT_ID);

        // Then
        final var restrictions = request.getClientMetadata().getVpFormatsSupported().getDcPlusSdJwt();
        assertThat(restrictions.getSdJwtAlgValues())
                .containsExactly("ES256");
        assertThat(restrictions.getKbJwtAlgValues())
                .containsExactly("ES256");
        server.verify();
    }

    @ParameterizedTest
    @ValueSource(strings = {"sd-jwt_alg_values", "kb-jwt_alg_values"})
    void requestObject_whenSignedVerifierAdvertisesAnEmptyList_thenRejectsIt(String field) throws JOSEException {
        // Given
        final var key = generateKey("ES256");
        publish(key);
        final var metadata = Map.of("vp_formats_supported", Map.of("dc+sd-jwt", Map.of(field, List.of())));
        final var signed = signedRequest(key, CLIENT_ID, metadata);
        serve(signed, SIGNED_REQUEST);
        serve(signed, SIGNED_REQUEST);

        // When / Then
        assertThatThrownBy(() -> wallet.getVerificationRequestObject(DEEPLINK + CLIENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field);
        assertThatThrownBy(() -> wallet.getVerificationDetailSigned(DEEPLINK + CLIENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(field);
        server.verify();
    }

    private void serve(String body, MediaType type) {
        server.expect(requestTo("https://localhost:8443/request"))
                .andRespond(withSuccess(body, type));
    }

    private void publish(JWK key) {
        final var trusted = new TrustedWalletSigner(KID, key.toPublicJWK());
        wallet.setVerifierSignerResolver(kid -> KID.equals(kid) ? trusted : null);
    }

    private static JWK generateKey(String algorithm) throws JOSEException {
        return "ES256".equals(algorithm) ? new ECKeyGenerator(Curve.P_256).generate()
                : new OctetKeyPairGenerator(Curve.Ed25519).generate();
    }

    private static String signedRequest(JWK key, String clientId) throws JOSEException {
        return signedRequest(key, clientId, null);
    }

    private static String signedRequest(JWK key, String clientId, Map<String, ?> metadata) throws JOSEException {
        final var header = new JWSHeader.Builder(key instanceof ECKey ? JWSAlgorithm.ES256 : JWSAlgorithm.Ed25519)
                .type(new JOSEObjectType("oauth-authz-req+jwt"))
                .customParam("profile_version", "swiss-profile-verification:1.0.0")
                .keyID(KID).build();
        final var jwt = new SignedJWT(header, new JWTClaimsSet.Builder()
                .claim("client_id", clientId).claim("nonce", "request-nonce")
                .claim("client_metadata", metadata).claim("response_mode", "direct_post").build());
        jwt.sign(key instanceof ECKey ec ? new ECDSASigner(ec) : new Ed25519Signer(key.toOctetKeyPair()));
        return jwt.serialize();
    }
}
