package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.eid.did_sidekicks.DidSidekicksException;
import ch.admin.eid.didresolver.DidResolveException;
import ch.admin.bj.swiyu.gen.issuer.model.ConfigurationOverride;
import ch.admin.bj.swiyu.gen.issuer.model.CreateCredentialOfferRequest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialOfferMetadataDto;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.RenewalResponse;
import ch.admin.bj.swiyu.gen.verifier.model.ConfigurationOverrideDto;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockserver.matchers.MatchType;
import org.mockserver.matchers.TimeToLive;
import org.mockserver.matchers.Times;
import org.mockserver.model.HttpRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant.SHORT_LIVED_REQUEST_OBJECT_TTL_SECONDS;
import static ch.admin.bj.swiyu.swiyu_test_wallet.flows.DidSigningFixtures.compactJwt;
import static ch.admin.bj.swiyu.swiyu_test_wallet.flows.DidSigningFixtures.statusUpload;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockserver.model.HttpRequest.request;
import static org.mockserver.model.HttpResponse.response;
import static org.mockserver.model.JsonBody.json;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class DidSigningRotationTest extends BaseTest {

    @Autowired
    private IssuerRuntimeFactory issuers;
    @Autowired
    private VerifierRuntimeFactory verifiers;

    @AfterEach
    void restoreDefaultStatusList() {
        mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
    }

    @ParameterizedTest(name = "secondary {0} to primary {1}")
    @CsvSource({"Ed25519, ES256", "ES256, Ed25519"})
    @XrayTest(key = "EIDOMNI-1779",
            summary = "Rotate the tenant signing identity through the Business Issuer renewal callback",
            description = """
                    Given two published DIDs with different assertion and status keys and an offer using the secondary DID.
                    When the Business Issuer returns the primary identity during renewal.
                    Then the credential, signed metadata and original status tokens verify with their respective keys
                    on both sides of the callback.
                    Spec: OID4VCI 1.0 §§8 and 12.2. Identity selection follows the product renewal contract.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_S1_CREATE_STATUS_LIST)
    void renewal_whenBusinessIssuerSwitchesIdentity_thenNewSignaturesUseTheSelectedDid(
            final String initial, final String renewed) throws Exception {
        // Given
        final var secondary = DidSigningFixtures.issuerIdentity(initial, initial);
        final var primary = DidSigningFixtures.issuerIdentity(renewed, renewed);
        primary.setAdditionalSigningIdentities(List.of(secondary));
        final var image = IssuerVariant.RENEWAL_SIGNING_KEYS.imageConfig(issuerImageConfig);
        image.setSurname("rotation_" + UUID.randomUUID().toString().substring(0, 8));
        final var issuer = issuers.start(new IssuerRuntimeFactory.StartRequest(IssuerVariant.RENEWAL_SIGNING_KEYS,
                primary, image, image.getBaseImage() + ":" + image.getImageTag(),
                IssuerMetadataFixtures.signingMetadata(true, renewed, initial), null));
        try (var _ = issuer.container()) {
            final var original = publishedSigner(secondary.getIssuerAssertKeyId(), "assertionMethod");
            final var next = publishedSigner(primary.getIssuerAssertKeyId(), "assertionMethod");
            assertThat(original.publicKey().getAlgorithm().getName()).isEqualTo(initial);
            assertThat(next.publicKey().getAlgorithm().getName()).isEqualTo(renewed);
            wallet.useIssuer(issuer);
            wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
            wallet.setTrustedIssuerMetadataSigner(original);
            wallet.setTrustedCredentialSigner(original);
            final var secondaryList = issuer.manager().createStatusList(10_000, 2, new ConfigurationOverride()
                    .issuerDid(original.did()).verificationMethod(secondary.getIssuerAuthKeyId())).getStatusRegistryUrl();
            final var primaryList = issuer.statusList().getStatusRegistryUrl();
            mockServices.setCurrentStatusList(original.did(), secondaryList);
            mockServices.serveOriginalStatusListToken(secondaryList);
            mockServices.serveOriginalStatusListToken(primaryList);
            assertThat(secondaryList).isNotEqualTo(primaryList);
            assertPublishedStatus(secondaryList, secondary.getIssuerAuthKeyId(), initial);
            assertPublishedStatus(primaryList, primary.getIssuerAuthKeyId(), renewed);
            final var ids = List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT);
            final var subject = CredentialSubjectFixtures.completeEmployeeProfile();
            final var offer = issuer.manager().createCredential(new CreateCredentialOfferRequest()
                    .metadataCredentialSupportedId(ids).credentialSubjectData(subject)
                    .credentialMetadata(new CredentialOfferMetadataDto().deferred(false))
                    .offerValiditySeconds(86400).statusLists(List.of(secondaryList))
                    .configurationOverride(new ConfigurationOverride().issuerDid(original.did())
                            .verificationMethod(original.keyId())));
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
            final var first = original.verify(entry.getVerifiableCredential(0).split("~", 2)[0],
                    "dc+sd-jwt", "swiss-profile-vc:1.0.0");
            assertThat(first.getJWTClaimsSet().getIssuer()).isEqualTo(original.did());
            assertThat(statusUri(first)).isEqualTo(secondaryList);
            presentOriginalCredential(entry, original.did());
            final var renewal = new RenewalResponse().metadataCredentialSupportedId(ids).credentialSubjectData(subject)
                    .statusLists(List.of(primaryList)).configurationOverride(new ConfigurationOverride()
                            .issuerDid(next.did()).verificationMethod(next.keyId()));
            final var callback = request().withMethod("POST").withPath("/renewal")
                    .withBody(json("{\"management_id\":\"" + offer.getManagementId() + "\"}",
                            MatchType.ONLY_MATCHING_FIELDS));
            try (var _ = registerRenewal(callback, renewal)) {
                final var tenant = entry.getCredentialOffer().getCredentialIssuerUriAsString();
                final var endpoint = issuer.serviceLocation().getContextualizedUri(
                        URI.create(tenant + "/.well-known/openid-credential-issuer"));
                assertThat(metadata(endpoint, original).getJWTClaimsSet().getSubject()).isEqualTo(tenant);
                assertThat(mockServerClient.retrieveRecordedRequests(callback)).isEmpty();

                // When
                final var proof = DPoPSupport.createDpopProofForToken(entry.getIssuerTokenUri().toString(),
                        wallet.collectDPoPNonce(entry), wallet.getDpopKeyPair(), wallet.getDpopPublicKey(),
                        entry.getToken().getRefreshToken());
                entry.setToken(wallet.collectRefreshTokenWithDPoP(entry, proof));
                wallet.setTrustedCredentialSigner(next);
                entry.generateHolderKeys(1);
                entry.createProofs(wallet.collectCNonce(entry));
                wallet.postCredentialRequest(entry);

                // Then
                assertThat(mockServerClient.retrieveRecordedRequests(callback)).hasSize(1);
                assertThat(entry.getIssuedCredentials()).hasSize(2);
                final var updated = next.verifySignature(entry.getVerifiableCredential(1).split("~", 2)[0],
                        "dc+sd-jwt", "swiss-profile-vc:1.0.0");
                assertThat(updated.getJWTClaimsSet().getIssuer()).isEqualTo(next.did());
                assertThat(statusUri(updated)).isEqualTo(primaryList);
                assertThat(metadata(endpoint, next).getJWTClaimsSet().getSubject()).isEqualTo(tenant);
                issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
            }
        }
    }

    @ParameterizedTest(name = "secondary {0} with primary {1}")
    @CsvSource({"Ed25519, ES256", "ES256, Ed25519"})
    @XrayTest(key = "EIDOMNI-1780",
            summary = "The selected secondary Verifier signs a fresh Request Object after expiry",
            description = """
                    Given a pending session that explicitly selects a secondary authentication key.
                    When the Wallet waits until the first Request Object expires and retrieves a fresh one.
                    Then both signatures identify the same secondary DID and the new document completes the session.
                    Spec: OID4VP 1.0 §§5.8 and 8.6, RFC 7519 §§4.1.4 and 4.1.6.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    void requestObject_whenExpired_thenTheSameSecondaryIdentitySignsTheRenewal(
            final String selected, final String primary) throws Exception {
        DidSigningFixtures.skipEd25519RequestObjectSigning(selected);

        // Given
        final var config = DidSigningFixtures.verifierIdentity(primary);
        final var secondary = DidSigningFixtures.verifierIdentity(selected);
        config.setAdditionalSigningIdentities(List.of(secondary));
        final var variant = VerifierVariant.SHORT_LIVED_REQUEST_OBJECT;
        final var image = variant.imageConfig(verifierImageConfig);
        image.setMultipleSigningKeys(true);
        image.setSurname("refresh_" + UUID.randomUUID().toString().substring(0, 8));
        final var verifier = verifiers.start(new VerifierRuntimeFactory.StartRequest(variant, config,
                image, image.getBaseImage() + ":" + image.getImageTag(), null));
        try (var _ = verifier.container()) {
            wallet.useVerifier(verifier);
            final var signer = publishedSigner(secondary.getVerifierAuthKeyId(), "authentication");
            assertThat(signer.publicKey().getAlgorithm().getName()).isEqualTo(selected);
            final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
            final var verification = verifier.manager().verificationRequest().acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withDCQL().jwtSecure().encrypted()
                    .configurationOverride(new ConfigurationOverrideDto().verifierDid(signer.did())
                            .verificationMethod(signer.keyId())).createManagementResponse();
            final var link = verification.getVerificationDeeplink();
            final var first = signer.verify(wallet.getVerificationDetailSigned(link),
                    "oauth-authz-req+jwt", "swiss-profile-verification:1.0.0").getJWTClaimsSet();
            assertThat(first.getStringClaim("client_id")).isEqualTo("decentralized_identifier:" + signer.did());
            assertThat(first.getExpirationTime()).isAfter(first.getIssueTime());

            // When
            await().atMost(Duration.ofSeconds(SHORT_LIVED_REQUEST_OBJECT_TTL_SECONDS + 4L))
                    .until(() -> Instant.now().isAfter(first.getExpirationTime().toInstant()));
            verifier.manager().verifyState(verification.getId(), VerificationStatus.PENDING);
            final var fresh = wallet.getVerifiedVerificationRequest(link, signer);

            // Then
            assertThat(fresh.issuedAt()).isGreaterThan(first.getIssueTime().toInstant().getEpochSecond());
            assertThat(fresh.expiresAt()).isGreaterThan(first.getExpirationTime().toInstant().getEpochSecond())
                    .isGreaterThan(Instant.now().getEpochSecond());
            assertThat(fresh.request().getClientId()).isEqualTo(first.getStringClaim("client_id"));
            assertThat(fresh.request().getNonce()).isEqualTo(first.getStringClaim("nonce"));
            final var presentation = wallet.createMatchingPresentation(fresh, entry.heldCredentials());
            assertThat(wallet.respondToVerifiedRequest(fresh, presentation).getStatusCode().is2xxSuccessful()).isTrue();
            final var result = verifier.manager().verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
        }
    }

    private AutoCloseable registerRenewal(final HttpRequest callback, final RenewalResponse renewal) {
        final var expectations = mockServerClient.when(callback, Times.unlimited(), TimeToLive.unlimited(), 100)
                .respond(response().withStatusCode(200).withHeader("Content-Type", "application/json")
                        .withBody(new ObjectMapper().writeValueAsString(renewal)));
        return () -> Arrays.stream(expectations).forEach(expectation -> mockServerClient.clear(expectation.getId()));
    }

    private void presentOriginalCredential(final WalletBatchEntry entry, final String issuerDid)
            throws DidResolveException, DidSidekicksException, ParseException {
        final var verification = verifierManager.verificationRequest().acceptedIssuerDid(issuerDid)
                .withDCQL().jwtSecure().encrypted().createManagementResponse();
        final var requestKey = publishedSigner(verifierConfig.getVerifierAuthKeyId(), "authentication");
        final var signedRequest = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(),
                requestKey);
        final var presentation = wallet.createMatchingPresentation(signedRequest, entry.heldCredentials());
        wallet.respondToVerifiedRequest(signedRequest, presentation);
        assertEvaluation(verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS),
                DEFAULT_CREDENTIAL_ID, true, VALID);
    }

    private TrustedWalletSigner publishedSigner(final String kid, final String relationship)
            throws DidResolveException, DidSidekicksException, ParseException {
        final var registry = URI.create("http://%s:%d".formatted(mockServerContainer.getHost(),
                mockServerContainer.getServerPort()));
        return new TrustedWalletSigner(kid, new PublishedDidKeys(restClient, registry).resolve(kid, relationship));
    }

    private void assertPublishedStatus(final String uri, final String kid, final String algorithm)
            throws DidResolveException, DidSidekicksException, ParseException {
        final var upload = statusUpload(uri);
        await().until(() -> mockServerClient.retrieveRecordedRequests(upload).length > 0);
        final var sent = mockServerClient.retrieveRecordedRequests(upload);
        final var token = publishedSigner(kid, "authentication").verify(compactJwt(sent[sent.length - 1]),
                "statuslist+jwt", "swiss-profile-vc:1.0.0");
        assertThat(token.getHeader().getAlgorithm().getName()).isEqualTo(algorithm);
        assertThat(token.getJWTClaimsSet().getSubject()).isEqualTo(uri);
    }

    private SignedJWT metadata(final URI endpoint, final TrustedWalletSigner signer) {
        final var compact = restClient.get().uri(endpoint).header("Accept", "application/jwt").retrieve().body(String.class);
        return signer.verify(compact, "openidvci-issuer-metadata+jwt", "swiss-profile-issuance:1.0.0");
    }

    private String statusUri(final SignedJWT jwt) {
        return JwtSupport.decodePayloadToJsonNode(jwt.serialize()).path("status").path("status_list").path("uri").asString();
    }
}
