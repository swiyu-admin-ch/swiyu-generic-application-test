package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.issuer.model.OAuthAuthorizationServerMetadata;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.Sha256Base64Url;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.client.RequestMatcher;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class WalletDpopAlgorithmTest {
    private static final String ISSUER = "https://issuer.example";
    private static final String LOCAL = "https://localhost:8443";
    private static final String TOKEN = "/token";
    private static final String OFFER = """
            {"credential_issuer":"https://issuer.example","credential_configuration_ids":["employee"],
             "grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"synthetic-code"}}}
            """;
    private static final String METADATA = """
            {"credential_issuer":"https://issuer.example","nonce_endpoint":"https://issuer.example/nonce",
             "credential_endpoint":"https://issuer.example/credential",
             "deferred_credential_endpoint":"https://issuer.example/deferred",
             "credential_configurations_supported":{"employee":{"format":"dc+sd-jwt","vct":"urn:employee",
              "proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}}}}
            """;
    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final Wallet wallet = new Wallet(builder.build(), new ServiceLocationContext("localhost", "8443"), null);
    private final Set<String> proofIds = new HashSet<>();

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "Ed25519"})
    void dpop_whenBothAlgorithmsAreAdvertised_thenAllRequestsUseTheSelectedKey(String algorithm) {
        // Given
        wallet.useDpopAlgorithm(JWSAlgorithm.parse(algorithm));
        final var key = wallet.getDpopPublicKey();
        assertThat(key.getAlgorithm().getName())
                .isEqualTo(algorithm);
        server.expect(requestTo(LOCAL + "/.well-known/openid-configuration"))
                .andRespond(withSuccess("""
                        {"issuer":"https://issuer.example","token_endpoint":"https://issuer.example/token",
                         "dpop_signing_alg_values_supported":["ES256","Ed25519"]}
                        """, MediaType.APPLICATION_JSON));
        server.expect(requestTo(LOCAL + "/.well-known/openid-credential-issuer"))
                .andRespond(withSuccess(METADATA, MediaType.APPLICATION_JSON));
        expectNonce("token-nonce");
        server.expect(requestTo(LOCAL + TOKEN)).andExpect(proof(key, TOKEN, "token-nonce", null))
                .andRespond(withSuccess("""
                        {"token_type":"DPoP","access_token":"initial","refresh_token":"refresh"}
                        """, MediaType.APPLICATION_JSON));
        server.expect(requestTo(LOCAL + TOKEN)).andExpect(proof(key, TOKEN, "refresh-nonce", null))
                .andRespond(withSuccess("""
                        {"token_type":"DPoP","access_token":"renewed","refresh_token":"new-refresh"}
                        """, MediaType.APPLICATION_JSON));
        final String pending = "{\"transaction_id\":\"" + UUID.randomUUID() + "\"}";
        expectNonce("credential-nonce");
        server.expect(requestTo(LOCAL + "/credential")).andExpect(proof(key, "/credential", "credential-nonce", "renewed"))
                .andRespond(withStatus(HttpStatus.ACCEPTED).contentType(MediaType.APPLICATION_JSON).body(pending));
        expectNonce("deferred-nonce");
        server.expect(requestTo(LOCAL + "/deferred")).andExpect(proof(key, "/deferred", "deferred-nonce", "renewed"))
                .andRespond(withStatus(HttpStatus.ACCEPTED).contentType(MediaType.APPLICATION_JSON).body(pending));

        // When
        final var offer = URI.create("swiyu://?credential_offer=" + URLEncoder.encode(OFFER, StandardCharsets.UTF_8));
        final var entry = wallet.receiveOfferAndCollectToken(offer, 1);
        final var refresh = wallet.createDpopProof(ISSUER + TOKEN, "refresh-nonce");
        entry.setToken(wallet.refreshTokenWithDPoP(entry, refresh));
        entry.createProofs("holder-nonce");
        wallet.postCredentialRequest(entry);
        wallet.getCredentialFromTransactionId(entry);

        // Then
        assertThat(proofIds)
                .hasSize(4);
        assertThat(JwtSupport.parse(entry.getLastRequestProofs().getFirst()).getHeader().getAlgorithm())
                .isEqualTo(JWSAlgorithm.ES256);
        server.verify();
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"dpop_signing_alg_values_supported\":[\"ES256\"]}",
            "{\"dpop_signing_alg_values_supported\":[\"EdDSA\"]}", "{\"dpop_signing_alg_values_supported\":[]}",
            "{\"dpop_signing_alg_values_supported\":null}"})
    void dpop_whenEd25519IsNotAdvertised_thenFailsBeforeSendingWithoutFallback(String metadata) {
        // Given
        wallet.useDpopAlgorithm(JWSAlgorithm.Ed25519);
        final var entry = wallet.createWalletBatchEntry();
        entry.setIssuerWellKnownConfiguration(new OAuthAuthorizationServerMetadata());
        entry.setIssuerWellKnownConfigurationRaw(new ObjectMapper().readTree(metadata));
        final var proof = wallet.createDpopProof(ISSUER + TOKEN, "nonce");

        // When / Then
        assertThatThrownBy(() -> wallet.collectTokenWithDPoP(entry, proof))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("dpop_signing_alg_values_supported");
        assertThat(wallet.getDpopPublicKey().getAlgorithm())
                .isEqualTo(JWSAlgorithm.Ed25519);
        server.verify();
    }

    @Test
    void dpop_whenOnlyEd25519IsAdvertised_thenAcceptsEd25519() {
        // Given
        wallet.useDpopAlgorithm(JWSAlgorithm.Ed25519);
        final var entry = wallet.createWalletBatchEntry();
        entry.setIssuerWellKnownConfiguration(new OAuthAuthorizationServerMetadata()
                .dpopSigningAlgValuesSupported(List.of("Ed25519")));

        // When
        final var proof = wallet.createDpopProof(ISSUER + TOKEN, "nonce");

        // Then
        assertThat(WalletSigningAlgorithms.checkDpop(entry, proof))
                .isEqualTo(proof);
    }

    @Test
    void dpop_whenAlgorithmIsUnsupportedByWallet_thenRejectsIt() {
        assertThatThrownBy(() -> wallet.useDpopAlgorithm(JWSAlgorithm.ES384))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("ES384");
    }

    private void expectNonce(String nonce) {
        server.expect(requestTo(LOCAL + "/nonce"))
                .andRespond(withSuccess("{\"c_nonce\":\"holder-nonce\"}", MediaType.APPLICATION_JSON)
                        .header("DPoP-Nonce", nonce));
    }

    private RequestMatcher proof(JWK key, String path, String nonce, String token) {
        return request -> {
            final var jwt = JwtSupport.parse(request.getHeaders().getFirst("DPoP"));
            assertThat(jwt.getHeader().getType().getType())
                    .isEqualTo("dpop+jwt");
            assertThat(jwt.getHeader().getCustomParam("profile_version"))
                    .isEqualTo("swiss-profile-issuance:1.0.0");
            assertThat(jwt.getHeader().getAlgorithm())
                    .isEqualTo(key.getAlgorithm());
            assertThat(jwt.getHeader().getJWK())
                    .isEqualTo(key);
            assertThat(JdkSignature.verifies(jwt, key))
                    .isTrue();
            final var claims = jwt.getPayload().toJSONObject();
            assertThat(claims)
                    .containsEntry("htu", ISSUER + path)
                    .containsEntry("htm", "POST")
                    .containsEntry("nonce", nonce);
            if (token == null) {
                assertThat(claims)
                        .doesNotContainKey("ath");
            } else {
                assertThat(claims)
                        .containsEntry("ath", Sha256Base64Url.ofUsAscii(token));
            }
            final var id = (String) claims.get("jti");
            assertThat(id)
                    .isNotBlank();
            proofIds.add(id);
        };
    }
}
