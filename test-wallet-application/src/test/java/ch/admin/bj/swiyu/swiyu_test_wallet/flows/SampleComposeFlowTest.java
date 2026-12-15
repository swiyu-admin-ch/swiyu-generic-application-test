package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CreateCredentialOfferRequest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.StatusList;
import ch.admin.bj.swiyu.gen.verifier.model.DcqlCredentialDto;
import ch.admin.bj.swiyu.gen.verifier.model.DcqlCredentialMetaDto;
import ch.admin.bj.swiyu.gen.verifier.model.DcqlQueryDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.TrustMethod;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationPurpose;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.BusinessIssuer;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.verifier.BusinessVerifier;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.Wallet;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import lombok.extern.slf4j.Slf4j;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.dcqlClaim;
import static org.assertj.core.api.Assertions.assertThat;

@Slf4j
@EnabledIfSystemProperty(named = "sample.compose", matches = "true")
class SampleComposeFlowTest {

    @Test
    @XrayTest(
            key = "EIDOMNI-1639",
            summary = "The Wallet collects and presents a Credential using the Compose samples",
            description = """
                    Given the published Issuer and Verifier samples are running.
                    When the Wallet collects a Credential Offer and presents that Credential to the Verifier.
                    Then the Business Issuer reads ISSUED and the Business Verifier reads SUCCESS.
                    Spec: OID4VCI 1.0 §3.5, §§6–8. OID4VP 1.0 §6.1, §§8.3.1 and 8.6.
                    """)
    void sampleCredential_whenCollectedAndPresented_thenIssuedAndVerified() throws Exception {
        // Given
        final var issuerUrl = URI.create(System.getProperty("sample.issuer.url"));
        final var verifierUrl = URI.create(System.getProperty("sample.verifier.url"));
        final String issuerDid = System.getProperty("sample.issuer.did");
        final var issuer = new BusinessIssuer(IssuerConfig.builder().issuerServiceUrl(issuerUrl.toString()).build());
        final var verifier = new BusinessVerifier(verifierUrl.toString());
        final var wallet = new Wallet(walletHttpClient(), location(issuerUrl), location(verifierUrl));
        wallet.setProfile(WalletProfile.swiss());
        final Map<String, Object> claims = Map.of("given_name", "Sample", "family_name", "Test", "birth_date", "1990-01-01");
        final boolean live = Boolean.getBoolean("sample.live");
        final boolean trusted = Boolean.getBoolean("sample.trusted");
        final var trust = live ? new SampleTrustChecks() : null;
        final String verifierDid = System.getProperty("sample.verifier.did");
        if (trusted) {
            assertThat(live).isTrue();
            final var signer = trust.signer(issuerDid, System.getProperty("sample.issuer.key.id"));
            wallet.setTrustedIssuerMetadataSigner(signer);
            wallet.setTrustedCredentialSigner(signer);
        }
        final List<String> statusLists = live ? List.of(sandboxStatusList(issuer).getStatusRegistryUrl()) : List.of();

        // When the Wallet collects the Credential Offer
        log.info("[OID4VCI] Business Issuer creates an immediate Credential Offer for my-test-vc");
        final var offer = issuer.createCredential(new CreateCredentialOfferRequest()
                .metadataCredentialSupportedId(List.of("my-test-vc"))
                .credentialSubjectData(claims)
                .offerValiditySeconds(300)
                .statusLists(statusLists));
        issuer.verifyStatus(offer.getManagementId(), CredentialStatusType.OFFERED);
        log.info("[OID4VCI] Business Issuer reads OFFERED");

        log.info("[OID4VCI] Wallet opens the offer, discovers metadata and exchanges the Pre-Authorized Code using DPoP");
        final var issuance = wallet.receiveOfferAndCollectToken(URI.create(offer.getOfferDeeplink()), 1);
        if (trusted) {
            trust.verifyIdentity(issuance.getIssuerMetadata().getCredentialIssuerIdentityTrustStatement(), issuerDid);
            log.info("[OID4VCI] Issuer Identity Trust Statement signature, subject and status are VALID");
        }

        log.info("[OID4VCI] Wallet fetches a nonce and requests one encrypted, holder-bound SD-JWT credential");
        issuance.setCNonce(wallet.collectCNonce(issuance));
        issuance.createProofs();
        wallet.getVerifiableCredentialFromIssuer(issuance);

        // Then the Wallet holds one Credential and the Business Issuer reads ISSUED
        assertThat(issuance.getIssuedCredentials().size())
                .as("Number of credentials collected by the Wallet")
                .isEqualTo(1);
        SdJwtAssert.assertThat(issuance.getVerifiableCredential(0))
                .hasExactlyInAnyOrderDisclosures(claims);
        issuer.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        log.info("[OID4VCI] Wallet received one credential with the expected disclosures. Business Issuer reads ISSUED");

        // When the same Wallet presents that Credential to the Verifier
        log.info("[OID4VP] Business Verifier creates a signed DCQL request for family_name using direct_post.jwt");
        final var query = new DcqlQueryDto().credentials(List.of(new DcqlCredentialDto()
                .id("sample")
                .format("dc+sd-jwt")
                .meta(new DcqlCredentialMetaDto().vctValues(List.of("betaid-sdjw-v2")))
                .claims(List.of(dcqlClaim("family_name")))
                .requireCryptographicHolderBinding(true)))
                .credentialSets(null);
        final var verificationBuilder = verifier.verificationRequest().dcqlQuery(query).jwtSecure().encrypted();
        final String scope = "ch.swiyu.sample-tests.family-name.v1";
        if (trusted) {
            verificationBuilder.acceptedIssuerDids(List.of())
                    .verificationPurpose(new VerificationPurpose().scope(scope)
                            .purposeName(Map.of("default", "Sample name verification"))
                            .purposeDescription(Map.of("default", "Validate a synthetic sample credential's family name")));
            log.info("[OID4VP] Business Verifier requests a real vqPS without an Issuer DID allowlist");
        } else {
            verificationBuilder.acceptedIssuerDid(issuerDid);
        }
        final var verification = verificationBuilder.createManagementResponse();
        verifier.verifyState(verification.getId(), VerificationStatus.PENDING);
        log.info("[OID4VP] Business Verifier reads PENDING");

        log.info("[OID4VP] Wallet opens the verification link and fetches the signed Request Object");
        final RequestObject request;
        if (live) {
            final var signer = trust.verifierSigner(verifierDid, System.getProperty("sample.verifier.key.id"));
            request = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(), signer).request();
        } else {
            final var registry = URI.create(System.getProperty("sample.registry.url"));
            wallet.setVerifierSignerResolver(new PublishedDidKeys(wallet.getRestClient(), registry)::verifierSigner);
            request = wallet.getVerificationRequestObject(verification.getVerificationDeeplink());
        }
        log.info("[OID4VP] Wallet verified the Request Object signature and Verifier client_id");
        if (trusted) {
            wallet.setTrustConfig(trust.verifyVerifierStatements(request, verifierDid, scope));
            log.info("[OID4VP] Verifier Identity Trust Statement signature, subject and status are VALID");
            log.info("[OID4VP] Real vqPS signature, scope and registry publication are VALID");
        }
        log.info("[OID4VP] Wallet sends an encrypted presentation of the collected credential with key binding");
        final var presentation = issuance.createSelectiveDisclosurePresentationForSdJwtIndex(0, request);
        wallet.respondToVerification(request, presentation);

        // Then the Business Verifier reads SUCCESS and only the requested claim
        final var result = verifier.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        assertThat(result.getWalletResponse().getDcqlResponse())
                .containsOnlyKeys("sample")
                .containsEntry("sample", Map.of("family_name", List.of(claims.get("family_name"))));
        log.info("[OID4VP] Business Verifier reads SUCCESS with the expected family_name disclosure");
        if (live) {
            assertEvaluation(result, "sample", true, VALID);
            log.info("[OID4VP] Business Verifier confirms VALID using the Sandbox Status Registry");
        }
        if (trusted) {
            assertThat(result.getCredentialEvaluation().get("sample")).singleElement().satisfies(evaluation -> {
                assertThat(evaluation.getTrustMarkers()).isNotNull();
                assertThat(evaluation.getTrustMarkers().getIsTrusted()).isTrue();
                assertThat(evaluation.getTrustMarkers().getTrustMethod()).isEqualTo(TrustMethod.TRUST_PROTOCOL_2_0);
            });
            log.info("[OID4VP] Business Verifier confirms TRUST_PROTOCOL_2_0 and isTrusted=true without allowlist");
        }
    }

    /** Reuse the status list and its indexes from the persisted local Issuer database. */
    private StatusList sandboxStatusList(BusinessIssuer issuer) throws IOException {
        final var stateFile = Path.of(System.getProperty("sample.status-list-state"));
        final StatusList statusList;
        if (Files.exists(stateFile)) {
            log.info("[OID4VCI] Business Issuer reuses the Sandbox Status List");
            statusList = issuer.getStatusListById(UUID.fromString(Files.readString(stateFile).strip()));
        } else {
            log.info("[OID4VCI] Business Issuer creates a Status List in the Sandbox");
            statusList = issuer.createStatusList(10000, 2);
            Files.writeString(stateFile, statusList.getId().toString(), StandardOpenOption.CREATE_NEW);
        }
        assertThat(URI.create(statusList.getStatusRegistryUrl()).getHost())
                .as("Status List is hosted by the Sandbox Status Registry")
                .isEqualTo("status-reg.trust-infra.swiyu-int.admin.ch");
        assertThat(statusList.getRemainingListEntries()).isPositive();
        log.info("[OID4VCI] Sandbox Status List is available");
        return statusList;
    }

    private RestClient walletHttpClient() {
        final var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(3));
        factory.setReadTimeout(Duration.ofSeconds(10));
        return RestClient.builder()
                .requestFactory(factory)
                .defaultStatusHandler(HttpStatusCode::isError, (request, response) -> {
                    throw new IllegalStateException("Wallet API call returned HTTP " + response.getStatusCode().value());
                })
                .requestInterceptor((request, body, execution) -> {
                    final String path = request.getURI().getPath().replaceAll("/[0-9a-fA-F-]{36}(?=/|$)", "/{id}");
                    final var response = execution.execute(request, body);
                    log.info("[Wallet HTTP] {} {} -> {}", request.getMethod(), path, response.getStatusCode().value());
                    return response;
                })
                .build();
    }

    private ServiceLocationContext location(URI url) {
        return new ServiceLocationContext(url.getHost(), Integer.toString(url.getPort()));
    }
}
