package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.http.client.MockClientHttpRequest;
import tools.jackson.databind.ObjectMapper;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class VerifiedWalletRequestTest {

    @Test
    void request_whenSignedByTrustedVerifier_thenWalletPreservesTheFullDcqlQuery() throws Exception {
        final var builder = RestClient.builder();
        final var mock = MockRestServiceServer.bindTo(builder).build();
        final var wallet = new Wallet(builder.build(), null, new ServiceLocationContext("localhost", "8443"));
        final var signer = new ECKeyGenerator(Curve.P_256).keyID("did:example:verifier#auth").generate();
        final var encryption = new ECKeyGenerator(Curve.P_256).algorithm(JWEAlgorithm.ECDH_ES).keyID("response").generate();
        final var clientId = "decentralized_identifier:did:example:verifier";
        final var header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType("oauth-authz-req+jwt"))
                .customParam("profile_version", "swiss-profile-verification:1.0.0")
                .keyID(signer.getKeyID()).build();
        final var query = Map.of("credentials", List.of(Map.of("id", "credential", "format", "dc+sd-jwt",
                "meta", Map.of("vct_values", List.of(TestSdJwtVc.VCT)),
                "trusted_authorities", List.of(Map.of("type", "did", "values", List.of(TestSdJwtVc.ISSUER_DID))))));
        final var jwt = new SignedJWT(header, new JWTClaimsSet.Builder()
                .audience("https://self-issued.me/v2").claim("client_id", clientId)
                .claim("response_type", "vp_token").claim("response_mode", "direct_post.jwt")
                .claim("nonce", "request-nonce").claim("state", "request-state")
                .claim("response_uri", "https://verifier.example/response")
                .claim("client_metadata", Map.of("jwks", Map.of("keys", List.of(encryption.toPublicJWK().toJSONObject())),
                        "encrypted_response_enc_values_supported", List.of("A256GCM")))
                .claim("dcql_query", query).build());
        jwt.sign(new ECDSASigner(signer));
        mock.expect(requestTo("https://localhost:8443/request"))
                .andRespond(withSuccess(jwt.serialize(), MediaType.parseMediaType("application/oauth-authz-req+jwt")));
        final var expectedPresentation = new AtomicReference<String>();
        mock.expect(requestTo("https://localhost:8443/response"))
                .andExpect(request -> {
                    final var form = ((MockClientHttpRequest) request).getBodyAsString();
                    assertThat(form).startsWith("response=");
                    assertEncryptedResponse(URLDecoder.decode(form.substring("response=".length()), StandardCharsets.UTF_8),
                            encryption, expectedPresentation.get());
                })
                .andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));

        final var deeplink = "swiyu-verify://?request_uri=https%3A%2F%2Fverifier.example%2Frequest&client_id="
                + clientId;

        final var verified = wallet.getVerifiedVerificationRequest(deeplink,
                new TrustedWalletSigner(signer.getKeyID(), signer.toECPublicKey()));

        assertThat(verified.request().getClientId())
                .isEqualTo(clientId);
        assertThat(verified.dcqlQuery().path("credentials").get(0).path("trusted_authorities")
                .get(0).path("values").get(0).asString())
                .isEqualTo(TestSdJwtVc.ISSUER_DID);
        final var inventory = wallet.createWalletBatchEntry();
        inventory.generateHolderKeys(1);
        final var issued = TestSdJwtVc.issueFor(inventory.getHolderPublicKeys().getFirst());
        inventory.addIssuedCredential(issued.serialized());
        final var presentation = wallet.createMatchingPresentation(verified, inventory.heldCredentials());
        expectedPresentation.set(presentation);
        // The verified request determines the response mode even though this Wallet has the legacy default profile.
        assertThat(wallet.respondToVerifiedRequest(verified, presentation).getStatusCode().is2xxSuccessful())
                .isTrue();
        mock.verify();
    }

    private static void assertEncryptedResponse(String compact, ECKey encryption, String presentation) {
        try {
            final var jwe = JWEObject.parse(compact);
            assertThat(jwe.getHeader().getKeyID())
                    .isEqualTo(encryption.getKeyID());
            jwe.decrypt(new ECDHDecrypter(encryption));
            final var payload = new ObjectMapper().readTree(jwe.getPayload().toString());
            assertThat(payload.path("state").asString())
                    .isEqualTo("request-state");
            assertThat(payload.path("vp_token").path("credential").get(0).asString())
                    .isEqualTo(presentation);
        } catch (JOSEException | ParseException e) {
            throw new AssertionError("Could not decrypt the Wallet's response", e);
        }
    }
}
