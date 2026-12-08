package ch.admin.bj.swiyu.swiyu_test_wallet.verifier;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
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
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.mockserver.model.HttpRequest;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockserver.model.HttpRequest.request;

@UseIssuers(IssuerVariant.COMPLETE)
@UseVerifiers(VerifierVariant.STATUS_LIST_CACHED)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class StatusListWidthCacheInteroperabilityE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1708",
            summary = "Verifier reuses independent cached standard status lists with different supported entry widths",
            description = """
                    Given two genuinely issued credentials refer to different published status lists with 1-bit and 8-bit entries,
                    and the Verifier has status-list caching enabled.
                    When the Wallet completes an independent valid presentation from each list, then repeats the legitimate
                    business requests while the lists are current.
                    Then each list is fetched once and reused, each evaluation is VALID, and the corresponding verification
                    returns its own requested data. No status is changed or expired list used during the cache-hit phase.
                    Spec: Token Status List draft 20 sections 4.1, 4.2, 8.3 and 13.7; Swiss VC profile sections 7.1 and 8;
                    product status-list cache configuration.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    void statusCache_whenTwoSupportedWidthsAreUsed_thenCurrentListsAreIndependentlyReused() {
        // Given: the smallest and largest supported widths are representative partitions, both with VALID entries.
        assertThat(verifierImageConfig.getStatusListCacheTtlMillis()).isPositive();
        final var oneBit = issueOnList(1, "Synthetic holder with one-bit list");
        final var eightBit = issueOnList(8, "Synthetic holder with eight-bit list");
        assertThat(oneBit.registryUrl()).isNotEqualTo(eightBit.registryUrl());
        final var oneBitFetch = listRequest(oneBit.registryUrl());
        final var eightBitFetch = listRequest(eightBit.registryUrl());
        final int oneBefore = fetchCount(oneBitFetch);
        final int eightBefore = fetchCount(eightBitFetch);

        // When: interleave two ordinary verification sessions to populate different cache entries.
        present(oneBit);
        assertThat(fetchCount(oneBitFetch)).isEqualTo(oneBefore + 1);
        assertThat(fetchCount(eightBitFetch)).isEqualTo(eightBefore);
        present(eightBit);
        assertThat(fetchCount(eightBitFetch)).isEqualTo(eightBefore + 1);
        assertThat(fetchCount(oneBitFetch)).isEqualTo(oneBefore + 1);

        // Then: distinct fresh verification requests use the current cached lists, not additional registry GETs.
        present(oneBit);
        present(eightBit);
        assertThat(fetchCount(oneBitFetch)).isEqualTo(oneBefore + 1);
        assertThat(fetchCount(eightBitFetch)).isEqualTo(eightBefore + 1);
    }

    private IssuedOnList issueOnList(final int bits, final String name) {
        final var list = issuerManager.createStatusList(10000, bits);
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        claims.put("name", name);
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final String uri = list.getStatusRegistryUrl();
        assertThat(JwtSupport.decodePayloadToJsonNode(entry.getVerifiableCredential(0).split("~", 2)[0])
                .path("status").path("status_list").path("uri").asString()).isEqualTo(uri);
        final String published = restClient.get().uri("http://%s:%d%s".formatted(mockServerContainer.getHost(),
                        mockServerContainer.getServerPort(), URI.create(uri).getPath())).retrieve().body(String.class);
        assertThat(JwtSupport.decodePayloadToJsonNode(published).path("status_list").path("bits").asInt()).isEqualTo(bits);
        return new IssuedOnList(entry, uri, name);
    }

    private void present(final IssuedOnList issued) {
        final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var requestObject = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        wallet.respondToVerification(requestObject, issued.entry().createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject));
        final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(issued.name()))));
    }

    private HttpRequest listRequest(final String uri) {
        return request().withMethod("GET").withPath(URI.create(uri).getPath());
    }

    private int fetchCount(final HttpRequest matcher) {
        return mockServerClient.retrieveRecordedRequests(matcher).length;
    }

    private record IssuedOnList(WalletBatchEntry entry, String registryUrl, String name) { }
}
