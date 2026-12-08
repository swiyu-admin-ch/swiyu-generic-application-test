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
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.ClearType;
import org.mockserver.model.HttpRequest;
import org.springframework.web.client.RestClientResponseException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.zip.InflaterInputStream;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.SUSPENDED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class StatusPublicationRecoveryE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1700",
            summary = "Credential Issuer restores a suspended credential after the status registry recovers",
            description = """
                    Given a genuinely issued credential suspended by the Business Issuer and its published status list.
                    When the status registry returns HTTP 500 during a normal revalidation request.
                    Then the failed management update leaves the credential suspended in management and on the registry.
                    After registry recovery a new management revalidation succeeds, the published index is VALID,
                    and the Wallet can complete a normal presentation with the expected business data.
                    Spec: Swiss VC profile Token Status List sections 5.1, 7.1 and 8; Generic Issuer README
                    Credential Management Status; SWIYU Core Business Status API updateStatusListEntry.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    @SuppressWarnings("PMD.ControlFlowInTest") // Always restore the scoped MockServer expectation.
    void statusPublication_whenRegistryUpdateFails_thenBusinessCanRevalidateAfterRecovery() throws IOException {
        // Given: a dedicated list avoids interfering with other publication routes.
        final var statusList = issuerManager.createStatusList(10000, 2);
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var reference = JwtSupport.decodePayloadToJsonNode(entry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list");
        assertThat(reference.path("uri").asString()).isEqualTo(statusList.getStatusRegistryUrl());
        final int index = reference.path("idx").asInt();
        final String registryPath = URI.create(statusList.getStatusRegistryUrl()).getPath();
        final String registryId = registryPath.substring(registryPath.lastIndexOf('/') + 1).replace(".jwt", "");
        final HttpRequest publication = request().withMethod("PUT")
                .withPath("/api/v[12]/status/business-entities/" + issuerConfig.getSwiyuPartnerId()
                        + "/status-list-entries/" + registryId);
        issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.SUSPENDED);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.SUSPENDED);
        assertThat(publishedStatus(registryPath, index)).isEqualTo(SUSPENDED);
        final int publicationsBefore = publications(publication).size();

        final String failedRoute = mockServerClient.when(publication, Times.unlimited(), TimeToLive.unlimited(), 100)
                .respond(response().withStatusCode(500).withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":\"Status registry temporarily unavailable\"}"))[0].getId();
        try {
            // When: the real registry publication fails; the management operation reports failure.
            final var error = assertThrows(RestClientResponseException.class,
                    () -> issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.ISSUED));
            assertThat(error.getStatusCode().isError()).isTrue();
            assertThat(publications(publication)).hasSizeGreaterThan(publicationsBefore).contains(500);
            issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.SUSPENDED);
            assertThat(publishedStatus(registryPath, index)).isEqualTo(SUSPENDED);
        } finally {
            mockServerClient.clear(failedRoute, ClearType.EXPECTATIONS);
        }

        // When: the Business Issuer explicitly repeats the legitimate management operation after recovery.
        final int requestsDuringOutage = publications(publication).size();
        issuerManager.updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.ISSUED);

        // Then: the actual registry and management data agree, and the now-valid credential is usable.
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        assertThat(publications(publication)).hasSizeGreaterThan(requestsDuringOutage);
        assertThat(publishedStatus(registryPath, index)).isEqualTo(VALID);
        final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var requestObject = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(requestObject, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject));
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
    }

    private List<Integer> publications(final HttpRequest publication) {
        return Arrays.stream(mockServerClient.retrieveRecordedRequestsAndResponses(publication))
                .map(pair -> pair.getHttpResponse().getStatusCode()).toList();
    }

    private int publishedStatus(final String registryPath, final int index) throws IOException {
        final String token = restClient.get()
                .uri("http://%s:%d%s".formatted(mockServerContainer.getHost(), mockServerContainer.getServerPort(), registryPath))
                .retrieve().body(String.class);
        final var statusList = JwtSupport.decodePayloadToJsonNode(token).path("status_list");
        final int bits = statusList.path("bits").asInt();
        assertThat(bits).isEqualTo(2);
        try (var inflater = new InflaterInputStream(new ByteArrayInputStream(
                Base64.getUrlDecoder().decode(statusList.path("lst").asString())))) {
            final int offset = index * bits;
            return (inflater.readAllBytes()[offset / Byte.SIZE] >>> (offset % Byte.SIZE)) & ((1 << bits) - 1);
        }
    }
}
