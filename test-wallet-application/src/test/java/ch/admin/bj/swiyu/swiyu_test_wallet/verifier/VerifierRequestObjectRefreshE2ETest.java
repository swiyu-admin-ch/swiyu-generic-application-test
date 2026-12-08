package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant.SHORT_LIVED_REQUEST_OBJECT_TTL_SECONDS;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@UseIssuers(IssuerVariant.COMPLETE)
@UseVerifiers(VerifierVariant.SHORT_LIVED_REQUEST_OBJECT)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class VerifierRequestObjectRefreshE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1713",
            summary = "Wallet retrieves a fresh signed request after the previous document expires",
            description = """
                    Given a pending verification that uses short-lived signed Request Objects and a valid credential.
                    When the Wallet discards an expired document and retrieves a fresh Request Object for the
                    still-pending business session, then the new document has a current validity window and the same
                    requested data. Using only the fresh document, the Wallet completes an encrypted presentation.
                    Spec: OID4VP 1.0 sections 5 and 8.3.1, Swiss verification profile section 5,
                    RFC 7519 sections 4.1.4 and 4.1.6. Retrieval of fresh documents during a pending session
                    is the Generic Verifier business lifecycle contract, not a required generic session TTL.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    void requestObject_whenPreviousDocumentExpires_thenFreshRetrievalAllowsNormalCompletion() throws Exception {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL()
                .jwtSecure().encrypted()
                .createManagementResponse();
        final String firstJwt = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
        final var firstPayload = JwtSupport.decodePayloadToJsonNode(firstJwt);
        final long firstExpiry = firstPayload.path("exp").asLong();
        assertThat(firstExpiry)
                .isGreaterThan(firstPayload.path("iat").asLong());
        verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);

        // When the Wallet waits until the previous document is no longer current.
        await().pollInterval(Duration.ofMillis(100))
                .atMost(Duration.ofSeconds(SHORT_LIVED_REQUEST_OBJECT_TTL_SECONDS + 4L))
                .until(() -> Instant.now().getEpochSecond() > firstExpiry);
        verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);
        final String freshJwt = wallet.getVerificationDetailSigned(verification.getVerificationDeeplink());
        final SignedJWT signedFreshRequest = SignedJWT.parse(freshJwt);
        final var freshPayload = JwtSupport.decodePayloadToJsonNode(freshJwt);

        // Then
        assertThat(freshPayload.path("iat").asLong())
                .isGreaterThan(firstPayload.path("iat").asLong());
        assertThat(freshPayload.path("exp").asLong())
                .isGreaterThan(firstExpiry)
                .isGreaterThan(Instant.now().getEpochSecond());
        assertThat(freshPayload.path("client_id"))
                .isEqualTo(firstPayload.path("client_id"));
        assertThat(freshPayload.path("dcql_query"))
                .isEqualTo(firstPayload.path("dcql_query"));
        assertThat(signedFreshRequest.getHeader().getKeyID())
                .isEqualTo(verifierConfig.getVerifierAuthKeyId());
        final var trustedKey = JWK.parseFromPEMEncodedObjects(verifierConfig.getVerifierAuthKeyPemString())
                .toECKey().toPublicJWK();
        assertThat(signedFreshRequest.verify(new ECDSAVerifier(trustedKey)))
                .isTrue();

        // When the Wallet uses only the currently valid document.
        final RequestObject request = JsonMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build()
                .readValue(signedFreshRequest.getPayload().toString(), RequestObject.class);
        final var presentation = entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);

        // Then
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }
}
