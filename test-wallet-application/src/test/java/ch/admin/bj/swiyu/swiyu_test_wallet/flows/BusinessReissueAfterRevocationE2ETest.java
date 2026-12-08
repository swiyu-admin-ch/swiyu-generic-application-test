package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.zip.InflaterInputStream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.REVOKED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class BusinessReissueAfterRevocationE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1686",
            summary = "Independent business reissue after revocation preserves historical result and new validity",
            description = """
                    Given an independently issued and successfully verified employee credential.
                    When the Business Issuer revokes it and creates a fresh offer with updated employment data.
                    Then the old status remains revoked in the published list, the replacement is valid
                    at a distinct index and can satisfy a new verification, and the already completed
                    business result remains the original historical result.
                    Spec: Token Status List draft 20 sections 4.1 and 4.2; Swiss VC profile section 7.1;
                    OID4VP section 8.6. Historical verification retrieval and independent reissue are product
                    business invariants, not a claim that an old revoked credential is currently valid.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCV_M3_RETRIEVE_VERIFICATION_RESULT)
    void businessReissue_whenOldCredentialIsRevoked_thenReplacementAndHistoricalResultRemainConsistent()
            throws IOException {
        // Given
        final var statusList = issuerManager.createStatusList(10000, 2);
        final var initialClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        initialClaims.put("job_title", "Synthetic role before reissue");
        final var originalOffer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, initialClaims);
        final var originalEntry = wallet.collectOffer(toUri(originalOffer.getOfferDeeplink()), 1);
        issuerManager.verifyStatus(originalOffer.getManagementId(), CredentialStatusType.ISSUED);

        final var originalVerification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("job_title")))
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var originalRequest = wallet.getVerificationRequestObject(originalVerification.getVerificationDeeplink());
        wallet.respondToVerification(originalRequest,
                originalEntry.createSelectiveDisclosurePresentationForSdJwtIndex(0, originalRequest));
        final var historical = verifierManager.verifyState(originalVerification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(historical, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(historical.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("job_title", List.of(initialClaims.get("job_title")))));

        // When the business invalidates the old issuance, then issues a separate replacement.
        issuerManager.updateState(originalOffer.getManagementId(), UpdateCredentialStatusRequestType.REVOKED);
        issuerManager.verifyStatus(originalOffer.getManagementId(), CredentialStatusType.REVOKED);
        final var replacementClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        replacementClaims.put("job_title", "Synthetic role after reissue");
        final var replacementOffer = issuerManager.createCredentialOffer(
                CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, replacementClaims);
        final var replacementEntry = wallet.collectOffer(toUri(replacementOffer.getOfferDeeplink()), 1);

        // Then the independent management entries and published status indexes stay distinct.
        assertThat(replacementOffer.getManagementId())
                .isNotEqualTo(originalOffer.getManagementId());
        issuerManager.verifyStatus(originalOffer.getManagementId(), CredentialStatusType.REVOKED);
        issuerManager.verifyStatus(replacementOffer.getManagementId(), CredentialStatusType.ISSUED);
        final var oldReference = JwtSupport.decodePayloadToJsonNode(originalEntry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");
        final var replacementReference = JwtSupport.decodePayloadToJsonNode(replacementEntry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");
        assertThat(oldReference.path("uri").asString())
                .isEqualTo(statusList.getStatusRegistryUrl());
        assertThat(replacementReference.path("uri").asString())
                .isEqualTo(statusList.getStatusRegistryUrl());
        final int oldIndex = oldReference.path("idx").asInt();
        final int replacementIndex = replacementReference.path("idx").asInt();
        assertThat(replacementIndex)
                .isNotEqualTo(oldIndex);
        final String published = restClient.get()
                .uri("http://%s:%d%s".formatted(mockServerContainer.getHost(), mockServerContainer.getServerPort(),
                        URI.create(statusList.getStatusRegistryUrl()).getPath()))
                .retrieve().body(String.class);
        final var statusData = JwtSupport.decodePayloadToJsonNode(published).path("status_list");
        final int bits = statusData.path("bits").asInt();
        assertThat(bits)
                .isEqualTo(2);
        final byte[] statuses;
        try (var decompressor = new InflaterInputStream(new ByteArrayInputStream(
                Base64.getUrlDecoder().decode(statusData.path("lst").asString())))) {
            statuses = decompressor.readAllBytes();
        }
        final int oldOffset = oldIndex * bits;
        final int replacementOffset = replacementIndex * bits;
        assertThat((statuses[oldOffset / Byte.SIZE] >>> (oldOffset % Byte.SIZE)) & ((1 << bits) - 1))
                .isEqualTo(REVOKED);
        assertThat((statuses[replacementOffset / Byte.SIZE] >>> (replacementOffset % Byte.SIZE)) & ((1 << bits) - 1))
                .isEqualTo(VALID);

        // When the Wallet presents only its current replacement credential
        final var replacementVerification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL(List.of(dcqlClaim("job_title")))
                .jwtSecure().encrypted()
                .createManagementResponse();
        final var replacementRequest = wallet.getVerificationRequestObject(replacementVerification.getVerificationDeeplink());
        wallet.respondToVerification(replacementRequest,
                replacementEntry.createSelectiveDisclosurePresentationForSdJwtIndex(0, replacementRequest));

        // Then
        final var currentResult = verifierManager.verifyState(replacementVerification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(currentResult, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(currentResult.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("job_title", List.of(replacementClaims.get("job_title")))));
        assertThat(verifierManager.getVerificationById(originalVerification.getId()))
                .usingRecursiveComparison()
                .isEqualTo(historical);
    }
}
