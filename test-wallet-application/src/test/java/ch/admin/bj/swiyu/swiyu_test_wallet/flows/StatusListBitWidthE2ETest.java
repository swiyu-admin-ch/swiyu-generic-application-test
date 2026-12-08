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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.MediaType;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.util.Base64;
import java.util.zip.InflaterInputStream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.REVOKED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class StatusListBitWidthE2ETest extends BaseTest {

    @ParameterizedTest(name = "Status list with {0} bits per credential")
    @ValueSource(ints = {1, 2, 4, 8})
    @XrayTest(key = "EIDOMNI-1699",
            summary = "Supported status-list bit widths interoperate from issuance to verification",
            description = """
                    Given a list using a supported entry width and two issued credentials with distinct list indexes.
                    When the Business Issuer revokes one offer, the registry publishes the corresponding status-list token.
                    Then the list retains its configured width, the independently decoded entries contain INVALID and VALID
                    respectively, and the Wallet's remaining valid credential satisfies an encrypted verification request.
                    Spec: Token Status List draft 20 sections 4.1 and 4.2; Swiss VC profile sections 7.1 and 8.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_C3_UPDATE_THE_STATUS_OF_AN_OFFER_OR_VC)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    void statusList_whenUsingSupportedBitWidth_thenPublishedEntriesAndValidPresentationAgree(final int bits)
            throws IOException {
        // Given
        // Keep the capacity below the configured management limit for every entry width.
        final var statusList = issuerManager.createStatusList(10000, bits);
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var revokedOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var validOffer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var otherWallet = newWallet();
        final var revokedEntry = otherWallet.collectOffer(toUri(revokedOffer.getOfferDeeplink()), 1);
        final var validEntry = wallet.collectOffer(toUri(validOffer.getOfferDeeplink()), 1);
        final var revokedReference = JwtSupport.decodePayloadToJsonNode(revokedEntry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");
        final var validReference = JwtSupport.decodePayloadToJsonNode(validEntry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");
        assertThat(revokedReference.path("uri").asString())
                .isEqualTo(statusList.getStatusRegistryUrl());
        assertThat(validReference.path("uri").asString())
                .isEqualTo(statusList.getStatusRegistryUrl());
        final int revokedIndex = revokedReference.path("idx").asInt();
        final int validIndex = validReference.path("idx").asInt();
        assertThat(revokedIndex)
                .isNotEqualTo(validIndex);

        // When
        issuerManager.updateState(revokedOffer.getManagementId(), UpdateCredentialStatusRequestType.REVOKED);

        // Then
        issuerManager.verifyStatus(revokedOffer.getManagementId(), CredentialStatusType.REVOKED);
        issuerManager.verifyStatus(validOffer.getManagementId(), CredentialStatusType.ISSUED);
        final var published = restClient.get()
                .uri("http://%s:%d%s".formatted(mockServerContainer.getHost(), mockServerContainer.getServerPort(),
                        URI.create(statusList.getStatusRegistryUrl()).getPath()))
                .retrieve()
                .toEntity(String.class);
        assertThat(published.getHeaders().getContentType())
                .isEqualTo(MediaType.parseMediaType("application/statuslist+jwt"));
        final var publishedStatusList = JwtSupport.decodePayloadToJsonNode(published.getBody()).path("status_list");
        assertThat(publishedStatusList.path("bits").asInt())
                .isEqualTo(bits);
        final byte[] statuses;
        try (var decompressor = new InflaterInputStream(new ByteArrayInputStream(
                Base64.getUrlDecoder().decode(publishedStatusList.path("lst").asString())))) {
            statuses = decompressor.readAllBytes();
        }
        assertThat(statusAt(statuses, bits, revokedIndex))
                .isEqualTo(REVOKED);
        assertThat(statusAt(statuses, bits, validIndex))
                .isEqualTo(VALID);

        final var verification = verifierManager.verificationRequest()
                .acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withUniversityDCQL()
                .encrypted()
                .createManagementResponse();
        final var request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        final var presentation = validEntry.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
    }

    /** Token Status List draft 20 section 4.1 packs entries from least to most significant bit. */
    private int statusAt(final byte[] statuses, final int bits, final int index) {
        final int offset = index * bits;
        return (statuses[offset / Byte.SIZE] >>> (offset % Byte.SIZE)) & ((1 << bits) - 1);
    }
}
