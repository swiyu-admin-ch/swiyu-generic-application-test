package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierSignedRequestJourneyE2ETest extends BaseTest {

    private static final MediaType REQUEST_JWT = MediaType.parseMediaType("application/oauth-authz-req+jwt");

    @Test
    @XrayTest(key = "EIDOMNI-1715",
            summary = "Swiss signed authorization request by reference is usable for encrypted selective presentation",
            description = """
                    Given a valid issued credential and a Business Verifier requesting an encrypted DCQL presentation.
                    When the Wallet retrieves the signed Request Object by its request_uri, validates the synthetic
                    trusted verifier signature and request parameters, and uses the verified request for presentation.
                    Then the advertised client identity, audience, response mode and encryption metadata agree,
                    and the actual verifier returns SUCCESS with exactly the requested data.
                    Spec: OID4VP 1.0 sections 5, 5.1, 5.8 and 8.3; Swiss verification profile sections 5, 5.1,
                    5.8 and 8; RFC 9101 section 6 and RFC 7515 section 5.2.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O1A_CREATE_SIGNED_REQUEST_OBJECT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void signedRequest_whenWalletRetrievesByReferenceAndUsesAdvertisedEncryption_thenValidPresentationSucceeds()
            throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure()
                .encrypted()
                .createManagementResponse();
        final var parameters = PathSupport.splitQuery(toUri(verification.getVerificationDeeplink()));
        final String clientId = "decentralized_identifier:" + verifierConfig.getVerifierDid();
        assertThat(parameters.get("client_id"))
                .isEqualTo(clientId);
        assertThat(parameters)
                .containsKey("request_uri")
                .doesNotContainKey("request");
        verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);

        // When
        final var response = restClient.get()
                .uri(wallet.getVerifierContext().getContextualizedUri(URI.create(parameters.get("request_uri"))))
                .accept(REQUEST_JWT)
                .retrieve()
                .toEntity(String.class);

        // Then
        assertThat(response.getStatusCode().value())
                .isEqualTo(200);
        assertThat(response.getHeaders().getContentType())
                .isNotNull()
                .matches(REQUEST_JWT::includes);
        final SignedJWT jwt = SignedJWT.parse(response.getBody());
        assertThat(jwt.getHeader().getType().getType())
                .isEqualTo("oauth-authz-req+jwt");
        assertThat(jwt.getHeader().getAlgorithm())
                .isEqualTo(JWSAlgorithm.ES256);
        assertThat(jwt.getHeader().getCustomParam("profile_version"))
                .isEqualTo("swiss-profile-verification:1.0.0");
        assertThat(jwt.getHeader().getKeyID())
                .isEqualTo(verifierConfig.getVerifierAuthKeyId());
        // The test trusts the public key of the synthetic verifier fixture, not an arbitrary request key.
        final var trustedKey = JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString())
                .toECKey().toPublicJWK();
        assertThat(jwt.verify(new ECDSAVerifier(trustedKey)))
                .isTrue();

        assertThat(jwt.getJWTClaimsSet().getAudience())
                .containsExactly("https://self-issued.me/v2");
        final var payload = JwtSupport.decodePayloadToJsonNode(response.getBody());
        assertThat(payload.path("client_id").asString())
                .isEqualTo(parameters.get("client_id"));
        assertThat(payload.path("response_type").asString())
                .isEqualTo("vp_token");
        assertThat(payload.path("response_mode").asString())
                .isEqualTo("direct_post.jwt");
        assertThat(payload.path("nonce").asString())
                .isNotBlank();
        assertThat(payload.path("response_uri").asString())
                .contains("/request-object/" + verification.getId() + "/response-data");
        assertThat(payload.path("dcql_query").path("credentials"))
                .hasSize(1);
        final var metadata = payload.path("client_metadata");
        final var keys = metadata.path("jwks").path("keys");
        assertThat(keys)
                .anySatisfy(key -> {
                    assertThat(key.path("alg").asString())
                            .isEqualTo("ECDH-ES");
                    assertThat(key.path("kty").asString())
                            .isEqualTo("EC");
                    assertThat(key.path("crv").asString())
                            .isEqualTo("P-256");
                });
        assertThat(metadata.path("encrypted_response_enc_values_supported"))
                .isNotEmpty();

        // When the Wallet uses the already verified signed document
        final RequestObject request = JsonMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build()
                .readValue(jwt.getPayload().toString(), RequestObject.class);
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        final var walletResponse = wallet.respondToVerificationWithVpTokens(request, List.of(presentation));

        // Then
        assertThat(walletResponse.getStatusCode().is2xxSuccessful())
                .isTrue();
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }
}
