package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.StatusListUpdate;
import ch.admin.bj.swiyu.gen.issuer.model.UpdateCredentialStatusRequestType;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationErrorResponseCode;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.CompleteEnvironmentTestConfiguration;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.TestConstants;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import ch.admin.eid.did_sidekicks.DidSidekicksException;
import ch.admin.eid.didresolver.DidResolveException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockserver.model.HttpRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.web.client.HttpClientErrorException;

import java.io.IOException;
import java.io.StringWriter;
import java.net.URI;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.UUID;
import java.util.regex.Pattern;

import static ch.admin.bj.swiyu.swiyu_test_wallet.flows.DidSigningFixtures.compactJwt;
import static ch.admin.bj.swiyu.swiyu_test_wallet.flows.DidSigningFixtures.statusUpload;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.REVOKED;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;

@SpringBootTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(CompleteEnvironmentTestConfiguration.class)
class DidSigningE2ETest extends BaseTest {

    @Autowired
    private IssuerRuntimeFactory issuerRuntimeFactory;

    @Autowired
    private VerifierRuntimeFactory verifierRuntimeFactory;

    @AfterEach
    void restoreDefaultStatusList() {
        // Starting a temporary Issuer also makes its list the registry's default for renewal requests.
        mockServices.setCurrentStatusList(issuerConfig.getIssuerDid(), getCurrentStatusList().getStatusRegistryUrl());
    }

    @ParameterizedTest(name = "{0} Issuer metadata and SD-JWT")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(
            key = "EIDOMNI-1765",
            summary = "Credential Issuer signs metadata and a credential with its DID assertion key",
            description = """
                    Given an Issuer with an ES256 or Ed25519 assertion key and a separate status key.
                    When the Wallet requests signed metadata and collects a holder-bound credential.
                    Then the Wallet verifies both signatures with the resolved DID key and the offer reaches ISSUED.
                    Spec: OID4VCI 1.0 §12.2.3 and §8.3, RFC 9864 §2.2 for Ed25519.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_M1_PROVIDE_METADATA_RELATED_TO_VCS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void credentialIssuance_whenAssertionKeyIsConfigured_thenWalletVerifiesMetadataAndCredential(
            final String algorithm) throws Exception {
        // Given
        final var issuer = startIssuer("ES256", algorithm);
        final var container = issuer.container();
        try (container) {
            final var signer = resolveSigner(issuer.config().getIssuerAssertKeyId(), "assertionMethod");
            assertThat(signer.publicKey().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.parse(algorithm));
            wallet.useIssuer(issuer);
            wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
            wallet.setTrustedIssuerMetadataSigner(signer);
            wallet.setTrustedCredentialSigner(signer);
            final var configuration = CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT;
            final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
            final var offer = issuer.manager().createCredentialOffer(configuration, claims);

            // When
            final var globalUri = URI.create(TestConstants.ISSUER_URL + "/.well-known/openid-credential-issuer");
            final var globalMetadata = restClient.get()
                    .uri(issuer.serviceLocation().getContextualizedUri(globalUri))
                    .accept(MediaType.parseMediaType("application/jwt"))
                    .retrieve().body(String.class);
            final var globalJwt = signer.verify(globalMetadata,
                    "openidvci-issuer-metadata+jwt", "swiss-profile-issuance:1.0.0");
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);

            // Then
            assertThat(globalJwt.getJWTClaimsSet().getSubject())
                    .isEqualTo(TestConstants.ISSUER_URL);
            assertThat(globalJwt.getJWTClaimsSet().getStringClaim("credential_issuer"))
                    .isEqualTo(TestConstants.ISSUER_URL);
            assertThat(entry.getIssuerMetadata().getCredentialConfigurationsSupported().get(configuration)
                    .getCredentialSigningAlgValuesSupported())
                    .containsExactly(algorithm);
            SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                    .hasBatchSize(1)
                    .allHaveExactlyInAnyOrderDisclosures(claims);
            final var credential = SignedJWT.parse(entry.getVerifiableCredential(0).split("~", 2)[0]);
            assertThat(credential.getHeader().getAlgorithm().getName())
                    .isEqualTo(algorithm);
            assertThat(credential.getHeader().getKeyID())
                    .isEqualTo(signer.keyId());
            issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        }
    }

    @ParameterizedTest(name = "{0} Issuer status list")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(
            key = "EIDOMNI-1724",
            summary = "Credential Issuer signs both status list publications with its configured DID key",
            description = """
                    Given an Issuer with separate status and credential keys.
                    When the Issuer creates and republishes a status list.
                    Then both original uploads verify with the resolved ES256 or Ed25519 status key.
                    Spec: Swiss VC profile §5.1, RFC 9864 §2.2 for Ed25519.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_S1_CREATE_STATUS_LIST)
    void statusList_whenRepublished_thenBothUploadsVerifyWithStatusKey(final String algorithm) throws Exception {
        // Given
        final var issuer = startIssuer(algorithm, "ES256");
        final var container = issuer.container();
        try (container) {
            final var signer = resolveSigner(issuer.config().getIssuerAuthKeyId(), "authentication");
            assertThat(signer.publicKey().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.parse(algorithm));
            final var list = issuer.statusList();
            final var upload = statusUpload(list.getStatusRegistryUrl());
            await().untilAsserted(() -> assertThat(mockServerClient.retrieveRecordedRequests(upload))
                    .isNotEmpty());
            final var initial = mockServerClient.retrieveRecordedRequests(upload);

            // When
            issuer.manager().updateStatusListRegistryEntry(list.getId(), new StatusListUpdate());

            // Then inspect the Issuer's PUTs. The mock signs its own GET responses.
            await().untilAsserted(() -> assertThat(mockServerClient.retrieveRecordedRequests(upload))
                    .hasSizeGreaterThan(initial.length));
            final var uploads = mockServerClient.retrieveRecordedRequests(upload);
            for (var publication : new HttpRequest[]{initial[0], uploads[initial.length]}) {
                final var token = signer.verify(compactJwt(publication), "statuslist+jwt", "swiss-profile-vc:1.0.0");
                final var claims = token.getJWTClaimsSet();
                assertThat(claims.getSubject())
                        .isEqualTo(list.getStatusRegistryUrl());
                assertThat(claims.getExpirationTime())
                        .isNotNull();
                assertThat(claims.getJSONObjectClaim("status_list"))
                        .containsKeys("bits", "lst");
            }
        }
    }

    @ParameterizedTest(name = "{0} Verifier Request Object")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(
            key = "EIDOMNI-1766",
            summary = "Verifier signs a Request Object with its DID authentication key",
            description = """
                    Given a Verifier with an ES256 or Ed25519 authentication key and a Wallet holding a credential.
                    When the Wallet resolves the Verifier DID and verifies the original Request Object before responding.
                    Then the signature and client identifier match the Verifier DID and verification reaches SUCCESS.
                    Spec: OID4VP 1.0 §5.9.3, RFC 9101 §6.2 and RFC 9864 §2.2 for Ed25519.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCV_O1_REQUEST_VERIFICATION_OBJECT)
    @Tag(ReportingTags.UCV_O1A_CREATE_SIGNED_REQUEST_OBJECT)
    void requestObject_whenAuthenticationKeyIsConfigured_thenWalletVerifiesAndResponds(
            final String algorithm) throws Exception {
        DidSigningFixtures.skipEd25519RequestObjectSigning(algorithm);

        // Given
        wallet.setProfile(WalletProfile.swiss());
        final var offer = issuerManager.createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                CredentialSubjectFixtures.completeEmployeeProfile());
        final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
        final var verifier = startVerifier(algorithm);
        final var container = verifier.container();
        try (container) {
            final var signer = resolveSigner(verifier.config().getVerifierAuthKeyId(), "authentication");
            assertThat(signer.publicKey().getAlgorithm())
                    .isEqualTo(JWSAlgorithm.parse(algorithm));
            wallet.useVerifier(verifier);
            final var verification = verifier.manager().verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withDCQL().jwtSecure().encrypted()
                    .createManagementResponse();

            // When
            final var request = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(), signer);
            final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());

            // Then
            assertThat(wallet.respondToVerifiedRequest(request, presentation).getStatusCode().is2xxSuccessful())
                    .isTrue();
            verifier.manager().verifyState(verification.getId(), VerificationStatus.SUCCESS);
        }
    }

    @ParameterizedTest(name = "Issuer {0}, Verifier {1}")
    @CsvSource({"ES256, ES256", "ES256, Ed25519", "Ed25519, ES256", "Ed25519, Ed25519"})
    @XrayTest(
            key = "EIDOMNI-1725",
            summary = "Verifier accepts a valid credential and detects revocation using the original Issuer signatures",
            description = """
                    Given independent Issuer and Verifier DIDs with ES256 or Ed25519 keys for both verification methods.
                    When the Wallet collects a credential and presents it before and after revocation in fresh requests.
                    Then the Verifier validates the credential and the Issuer's signed status list, reports revocation
                    for the second presentation and preserves the first successful verification.
                    Spec: OID4VCI 1.0 §8.3 and §12.2.3, OID4VP 1.0 §5.9.3 and §8.6, Swiss VC profile §5.1.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    void presentation_whenIssuerRevokesCredential_thenVerifierReadsSignedStatusChange(
            final String issuerAlgorithm, final String verifierAlgorithm) throws Exception {
        DidSigningFixtures.skipEd25519RequestObjectSigning(verifierAlgorithm);

        // Given each component owns a separate DID. Only the Issuer signs the status tokens served by the registry.
        final var issuer = startIssuer(issuerAlgorithm, issuerAlgorithm);
        final var issuerRuntime = issuer.container();
        try (issuerRuntime) {
            final var verifier = startVerifier(verifierAlgorithm);
            final var verifierRuntime = verifier.container();
            try (verifierRuntime) {
                wallet.useComponents(issuer, verifier);
                wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
                final String issuerDid = issuer.config().getIssuerDid();
                final var assertionKey = resolveSigner(issuer.config().getIssuerAssertKeyId(), "assertionMethod");
                final var statusKey = resolveSigner(issuer.config().getIssuerAuthKeyId(), "authentication");
                final var requestKey = resolveSigner(verifier.config().getVerifierAuthKeyId(), "authentication");
                assertThat(assertionKey.publicKey().getAlgorithm())
                        .isEqualTo(JWSAlgorithm.parse(issuerAlgorithm));
                assertThat(statusKey.publicKey().getAlgorithm())
                        .isEqualTo(JWSAlgorithm.parse(issuerAlgorithm));
                assertThat(statusKey.publicKey().computeThumbprint())
                        .isNotEqualTo(assertionKey.publicKey().computeThumbprint());
                assertThat(requestKey.publicKey().getAlgorithm())
                        .isEqualTo(JWSAlgorithm.parse(verifierAlgorithm));
                wallet.setTrustedIssuerMetadataSigner(assertionKey);
                wallet.setTrustedCredentialSigner(assertionKey);
                final String statusUri = issuer.statusList().getStatusRegistryUrl();
                mockServices.serveOriginalStatusListToken(statusUri);
                final var offer = issuer.manager().createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                        CredentialSubjectFixtures.completeEmployeeProfile());
                final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
                issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
                final String credential = entry.getVerifiableCredential(0).split("~", 2)[0];
                final var status = JwtSupport.decodePayloadToJsonNode(credential).path("status").path("status_list");
                assertThat(status.path("uri").asString())
                        .isEqualTo(statusUri);
                final var upload = statusUpload(statusUri);
                final var retrieval = request().withMethod("GET").withPath(Pattern.quote(URI.create(statusUri).getPath()));
                final var current = readPublishedStatus(statusUri, statusKey);
                assertThat(current.getJWTClaimsSet().getSubject())
                        .isEqualTo(statusUri);
                final int reads = mockServerClient.retrieveRecordedRequests(retrieval).length;
                final var first = present(entry, issuerDid, verifier, requestKey);
                final var valid = verifier.manager().verifyState(first.getId(), VerificationStatus.SUCCESS);
                assertEvaluation(valid, DEFAULT_CREDENTIAL_ID, true, VALID);
                assertThat(mockServerClient.retrieveRecordedRequests(retrieval))
                        .hasSizeGreaterThan(reads);

                // When
                final int previousUploads = mockServerClient.retrieveRecordedRequests(upload).length;
                issuer.manager().updateState(offer.getManagementId(), UpdateCredentialStatusRequestType.REVOKED);
                issuer.manager().verifyStatus(offer.getManagementId(), CredentialStatusType.REVOKED);
                await().untilAsserted(() -> assertThat(mockServerClient.retrieveRecordedRequests(upload))
                        .hasSizeGreaterThan(previousUploads));
                final var updated = readPublishedStatus(statusUri, statusKey);
                assertThat(updated.getJWTClaimsSet().getSubject())
                        .isEqualTo(statusUri);
                assertThat(updated.getJWTClaimsSet().getJSONObjectClaim("status_list").get("lst"))
                        .isNotEqualTo(current.getJWTClaimsSet().getJSONObjectClaim("status_list").get("lst"));
                final var second = present(entry, issuerDid, verifier, requestKey);

                // Then
                final var revoked = verifier.manager().verifyState(second.getId(), VerificationStatus.FAILED);
                assertEvaluation(revoked, DEFAULT_CREDENTIAL_ID, false, REVOKED);
                verifier.manager().verifyState(first.getId(), VerificationStatus.SUCCESS);
            }
        }
    }

    @Test
    @XrayTest(key = "EIDOMNI-1767",
            summary = "An SEC1 P-256 status key with named parameters can sign the initial status list",
            description = """
                    Given a P-256 status key and its matching public key in the Issuer DID.
                    When the Issuer loads SEC1 with or without the optional embedded public key.
                    Then the first uploaded status token verifies against the published authentication key.
                    Spec: RFC 5915 §3. Support for both encodings is a compatibility expectation under EIDOMNI-1730.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_S1_CREATE_STATUS_LIST)
    void statusList_whenSec1EncodingVaries_thenOriginalSignatureVerifies() throws Exception {
        assertInitialStatusListSignature(true);
    }

    @Test
    @XrayTest(key = "EIDOMNI-1768",
            summary = "Issuer signs the initial status list with an SEC1 key without an embedded public key",
            description = """
                    Given an SEC1 P-256 private key without the publicKey field and a matching DID public key.
                    When the Issuer creates the first status list.
                    Then the original signature verifies against the published authentication key.
                    Spec: RFC 5915 §3. Product compatibility tracked in EIDOMNI-1730.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_S1_CREATE_STATUS_LIST)
    @Disabled("Bug ticket : EIDOMNI-1730")
    void statusList_whenSec1OmitsPublicKey_thenOriginalSignatureVerifies() throws Exception {
        assertInitialStatusListSignature(false);
    }

    private void assertInitialStatusListSignature(final boolean includePublicKey)
            throws NoSuchAlgorithmException, IOException, DidResolveException, DidSidekicksException, ParseException {
        // Given
        final var identity = sec1Identity(includePublicKey);
        final var variant = IssuerVariant.SIGNED_METADATA;
        final var image = variant.imageConfig(issuerImageConfig);
        image.setSurname("sec1_" + UUID.randomUUID().toString().substring(0, 8));

        // When the factory creates the first list, the product loads the configured signing key.
        final var issuer = issuerRuntimeFactory.start(new IssuerRuntimeFactory.StartRequest(variant, identity, image,
                image.getBaseImage() + ":" + image.getImageTag(), IssuerMetadataFixtures.credentialSigningMetadata("ES256"),
                null));
        try (var _ = issuer.container()) {
            // Then
            final var uri = issuer.statusList().getStatusRegistryUrl();
            final var signer = resolveSigner(identity.getIssuerAuthKeyId(), "authentication");
            final var upload = statusUpload(uri);
            await().until(() -> mockServerClient.retrieveRecordedRequests(upload).length > 0);
            final var first = compactJwt(mockServerClient.retrieveRecordedRequests(upload)[0]);
            assertThat(signer.verify(first, "statuslist+jwt", "swiss-profile-vc:1.0.0")
                    .getJWTClaimsSet().getSubject()).isEqualTo(uri);
        }
    }

    @ParameterizedTest(name = "{0} invalid status signature")
    @ValueSource(strings = {"ES256", "Ed25519"})
    @XrayTest(key = "EIDOMNI-1726",
            summary = "A damaged Issuer status signature causes a failed verification",
            description = """
                    Given a genuine credential and the original published status token.
                    When the registry serves a copy with a damaged signature.
                    Then the Verifier returns HTTP 400 and records FAILED with UNRESOLVABLE_STATUS_LIST.
                    Deviation: Only the signature of the original Status List Token changes.
                    Spec: RFC 7515 §5.2, OID4VP 1.0 §8.6 and Swiss VC profile, Status.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCV_O2C_CHECK_VC_STATUS_IN_REGISTRY)
    void presentation_whenStatusSignatureIsInvalid_thenVerifierRejectsTheToken(final String algorithm) throws Exception {
        // Given
        final var issuer = startIssuer(algorithm, algorithm);
        try (var _ = issuer.container()) {
            wallet.useIssuer(issuer);
            wallet.setProfile(WalletProfile.swiss().withSignedMetadataPreferred(true));
            final var did = issuer.config().getIssuerDid();
            final var assertion = resolveSigner(issuer.config().getIssuerAssertKeyId(), "assertionMethod");
            final var status = resolveSigner(issuer.config().getIssuerAuthKeyId(), "authentication");
            final var authentication = resolveSigner(verifierConfig.getVerifierAuthKeyId(), "authentication");
            wallet.setTrustedIssuerMetadataSigner(assertion);
            wallet.setTrustedCredentialSigner(assertion);
            final var uri = issuer.statusList().getStatusRegistryUrl();
            mockServices.serveOriginalStatusListToken(uri);
            final var offer = issuer.manager().createCredentialOffer(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
            final var uploads = mockServerClient.retrieveRecordedRequests(statusUpload(uri));
            assertThat(uploads).isNotEmpty();
            final var original = readPublishedStatus(uri, status);
            assertThat(original.serialize()).isEqualTo(compactJwt(uploads[uploads.length - 1]));
            final var verification = verifierManager.verificationRequest().acceptedIssuerDid(did)
                    .withDCQL().jwtSecure().encrypted().createManagementResponse();
            final var signedRequest = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(),
                    authentication);
            final var presentation = wallet.createMatchingPresentation(signedRequest, entry.heldCredentials());
            final var retrieval = request().withMethod("GET").withPath(Pattern.quote(URI.create(uri).getPath()));

            // When
            mockServices.enableCorruptStatusListSignature();
            assertThrows(IllegalStateException.class, () -> readPublishedStatus(uri, status));
            final int reads = mockServerClient.retrieveRecordedRequests(retrieval).length;
            final var error = assertThrows(HttpClientErrorException.class,
                    () -> wallet.respondToVerifiedRequest(signedRequest, presentation));

            // Then
            final var expected = VerificationErrorResponseCode.UNRESOLVABLE_STATUS_LIST;
            ApiErrorAssert.assertThat(error).hasStatus(400).hasError("invalid_transaction_data")
                    .hasDetail(expected.getValue()).hasErrorCode(expected.getValue());
            assertThat(mockServerClient.retrieveRecordedRequests(retrieval)).hasSizeGreaterThan(reads);
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.FAILED);
            assertThat(result.getWalletResponse().getErrorCode()).isEqualTo(expected);
            assertThat(result.getWalletResponse().getCredentialSubjectData()).isNullOrEmpty();
            mockServices.disableCorruptStatusListSignature();
            assertThat(readPublishedStatus(uri, status).serialize()).isEqualTo(original.serialize());
        }
    }

    private IssuerConfig sec1Identity(final boolean includePublicKey) throws NoSuchAlgorithmException, IOException {
        final var statusKey = DidSigningFixtures.keyPair("ES256");
        final var identity = IssuerConfig.createIssuerConfig(DidSigningFixtures.registryEntry(), statusKey,
                DidSigningFixtures.keyPair("ES256"));
        if (!includePublicKey) {
            final var key = (java.security.interfaces.ECPrivateKey) statusKey.getPrivate();
            final var sec1 = new ECPrivateKey(256, key.getS(), X9ObjectIdentifiers.prime256v1);
            assertThat(sec1.getPublicKey()).isNull();
            final var pem = new StringWriter();
            try (var writer = new PemWriter(pem)) {
                writer.writeObject(new PemObject("EC PRIVATE KEY", sec1.getEncoded()));
            }
            identity.setIssuerAuthKeyPemString(pem.toString());
        }
        return identity;
    }

    private ManagementResponse present(final WalletBatchEntry entry, final String issuerDid,
                                       final VerifierHandle verifier, final TrustedWalletSigner signer) {
        final var verification = verifier.manager().verificationRequest()
                .acceptedIssuerDid(issuerDid)
                .withDCQL().jwtSecure().encrypted()
                .createManagementResponse();
        final var request = wallet.getVerifiedVerificationRequest(verification.getVerificationDeeplink(), signer);
        final var presentation = wallet.createMatchingPresentation(request, entry.heldCredentials());
        wallet.respondToVerifiedRequest(request, presentation);
        return verification;
    }

    private SignedJWT readPublishedStatus(final String uri, final TrustedWalletSigner signer) {
        final var jwt = restClient.get()
                .uri("http://%s:%d%s".formatted(mockServerContainer.getHost(), mockServerContainer.getServerPort(),
                        URI.create(uri).getPath()))
                .retrieve().body(String.class);
        return signer.verify(jwt, "statuslist+jwt", "swiss-profile-vc:1.0.0");
    }

    private IssuerHandle startIssuer(final String statusAlgorithm, final String credentialAlgorithm)
            throws NoSuchAlgorithmException {
        final var config = DidSigningFixtures.issuerIdentity(statusAlgorithm, credentialAlgorithm);
        final var image = IssuerVariant.SIGNED_METADATA.imageConfig(issuerImageConfig);
        image.setSurname("did_" + UUID.randomUUID().toString().substring(0, 8));
        return issuerRuntimeFactory.start(new IssuerRuntimeFactory.StartRequest(IssuerVariant.SIGNED_METADATA,
                config, image, image.getBaseImage() + ":" + image.getImageTag(),
                IssuerMetadataFixtures.credentialSigningMetadata(credentialAlgorithm), null));
    }

    private VerifierHandle startVerifier(final String algorithm) throws NoSuchAlgorithmException {
        final var config = DidSigningFixtures.verifierIdentity(algorithm);
        final var image = VerifierVariant.DEFAULT.imageConfig(verifierImageConfig);
        image.setSurname("did_" + UUID.randomUUID().toString().substring(0, 8));
        return verifierRuntimeFactory.start(new VerifierRuntimeFactory.StartRequest(VerifierVariant.DEFAULT, config,
                image, image.getBaseImage() + ":" + image.getImageTag(), null));
    }

    private TrustedWalletSigner resolveSigner(final String keyId, final String relationship)
            throws DidResolveException, DidSidekicksException, ParseException {
        final var registry = URI.create("http://%s:%d".formatted(mockServerContainer.getHost(),
                mockServerContainer.getServerPort()));
        return new TrustedWalletSigner(keyId, new PublishedDidKeys(restClient, registry).resolve(keyId, relationship));
    }
}
