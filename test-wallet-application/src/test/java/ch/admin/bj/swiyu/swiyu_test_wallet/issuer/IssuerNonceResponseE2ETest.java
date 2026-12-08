package ch.admin.bj.swiyu.swiyu_test_wallet.issuer;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import java.util.Arrays;
import java.util.Locale;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;

@UseIssuers(IssuerVariant.COMPLETE)
@UseWallet(dpop = true, encryption = true, signedMetadata = true)
class IssuerNonceResponseE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1704",
            summary = "Public nonce endpoint returns non-cacheable challenges usable for protected issuance",
            description = """
                    Given a Wallet with a normal pre-authorized offer and its metadata.
                    When the Wallet requests a challenge at the advertised public Nonce Endpoint.
                    Then the JSON response provides a c_nonce and one DPoP-Nonce header, is marked no-store,
                    and the Wallet can use the received c_nonce in a valid proof for encrypted credential collection.
                    Spec: OID4VCI 1.0 sections 7.1, 7.2 and 8.2; Swiss issuance profile sections 7.2, 8.2;
                    RFC 9449 section 8.2.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void nonceEndpoint_whenWalletRequestsChallenge_thenNoStoreAndCredentialCollectionSucceeds() {
        // Given
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT, claims);
        final var entry = wallet.receiveOfferAndCollectToken(toUri(offer.getOfferDeeplink()), 1);

        // When the Wallet sends the public POST without an access token
        final var nonceResponse = wallet.collectNonce(entry);

        // Then
        assertThat(nonceResponse.getStatusCode().is2xxSuccessful())
                .isTrue();
        assertThat(nonceResponse.getHeaders().getContentType())
                .isNotNull()
                .matches(MediaType.APPLICATION_JSON::includes);
        final String cacheControl = nonceResponse.getHeaders().getCacheControl();
        assertThat(cacheControl)
                .isNotBlank();
        assertThat(Arrays.stream(cacheControl.split(","))
                .map(String::trim)
                .map(directive -> directive.toLowerCase(Locale.ROOT))
                .toList())
                .contains("no-store");
        assertThat(nonceResponse.getHeaders().get("DPoP-Nonce"))
                .singleElement()
                .satisfies(nonce -> assertThat(nonce).isNotBlank());
        assertThat(nonceResponse.getBody())
                .isNotNull();
        final String challenge = nonceResponse.getBody().getcNonce();
        assertThat(challenge)
                .isNotBlank();

        // When the Wallet uses the returned challenge in the normal Credential Request
        entry.setCNonce(challenge);
        entry.createProofs();
        final var credentialResponse = wallet.postCredentialRequest(entry);

        // Then
        CredentialResponseAssert.assertThat(credentialResponse)
                .hasCode(200)
                .isResponseEncrypted();
        SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                .hasBatchSize(1)
                .allHaveExactlyInAnyOrderDisclosures(claims);
        issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
    }
}
