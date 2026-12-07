package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.EnvironmentConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.ImageTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerImageConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.MockAttestationAuthority;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.junit.DisableIfImageTag;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.DpopProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.KeyAttestation;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.client.HttpClientErrorException;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.MOCKSERVER_HOST;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.UNTRUSTED_REGISTRY_HOST;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockserver.model.HttpRequest.request;

class IssuanceKeyAttestationTest extends BaseTest {

    @Autowired
    private IssuerRuntimeFactory issuerRuntimeFactory;

    @AfterEach
    void restoreDefaultAttestationAuthority() {
        wallet.setMockAttestationAuthority(mockAttestationAuthority);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-893",
            summary = "Bound SD-JWT credential issuance succeeds when key attestation is valid",
            description = """
                    This test validates that a bound SD-JWT credential is successfully issued when the wallet
                    provides a key attestation JWT signed by a key that matches the attestation authority's
                    DID document. The issued credential is then verified by the verifier.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @Tag(ReportingTags.UCV_O2A_VERIFY_PRESENTATION_SUBMISSION_AND_SD_JWT_CREDENTIAL)
    @DisableIfImageTag(
            issuer = {ImageTags.STABLE, ImageTags.RC},
            reason = "This feature is not available yet"
    )
    void boundNonDeferredCredential_whenKeyAttestationIsValid_thenSuccess() {
        // Given
        wallet.setMockAttestationAuthority(mockAttestationAuthority);
        final Map<String, Object> subjectClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        final String supportedMetadataId = CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT;

        // When
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(supportedMetadataId,
                subjectClaims);
        final WalletBatchEntry batchEntry = wallet.collectOffer(toUri(offer.getOfferDeeplink()));
        // Then
        SdJwtBatchAssert.assertThat(batchEntry.getIssuedCredentials())
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique()
                .allHaveExactlyInAnyOrderDisclosures(subjectClaims);

        // When
        for (int i = 0; i < batchEntry.getIssuedCredentials().size(); i++) {
            final ManagementResponse verification = verifierManager.verificationRequest()
                    .acceptedIssuerDid(issuerConfig.getIssuerDid())
                    .withUniversityDCQL()
                    .createManagementResponse();
            final RequestObject verificationDetails = wallet
                    .getVerificationRequestObject(verification.getVerificationDeeplink());
            verifierManager.verifyState(verification.getId(), VerificationStatus.PENDING);
            final String presentation = batchEntry.createPresentationForSdJwtIndex(i, verificationDetails);
            wallet.respondToVerification(verificationDetails, presentation);
            // Then
            verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1667",
            summary = "Credential Issuer accepts an Ed25519-signed key attestation from a trusted authority",
            description = """
                    Given a trusted attestation authority whose DID document publishes an Ed25519 assertion key.
                    When the Wallet sends ES256 DPoP and holder proofs with their respective Ed25519 key attestations.
                    Then the Credential Issuer resolves the authority and issues the requested credential.
                    Spec: OID4VCI 1.0 Appendices D.1 and F.1 and Swiss DPoP profile Appendix "Key Attestation".
                    EIDOMNI-1655 extends the ES256 algorithm in Swiss issuance profile D.1.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @EnabledIfSystemProperty(named = "ed25519KeyAttestation", matches = "true",
            disabledReason = "EIDOMNI-1655 requires an issuer image with Ed25519 attestation support")
    void boundCredential_whenTrustedAuthoritySignsAttestationWithEd25519_thenIssued() throws JOSEException {
        // Given
        final var signingKey = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final URI registryEntry = URI.create("https://%s/api/v1/did/%s".formatted(MOCKSERVER_HOST, UUID.randomUUID()));
        final var authority = MockAttestationAuthority.withEd25519SigningKey(registryEntry, signingKey);
        mockServices.registerAttestationAuthority(authority);
        final IssuerHandle defaultIssuer = currentIssuer;
        final IssuerHandle issuerWithEd25519Authority = startIssuerTrusting(authority);
        final var isolatedContainer = issuerWithEd25519Authority.container();
        try (isolatedContainer) {
            useIssuer(issuerWithEd25519Authority);
            wallet.setProfile(WalletProfile.swiss());
            final var subjectClaims = CredentialSubjectFixtures.completeEmployeeProfile();
            final var offer = issuerManager.createCredentialOffer(
                    CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT,
                    subjectClaims);
            final var entry = new WalletBatchEntry(wallet);
            entry.receiveDeepLinkAndValidateIt(toUri(offer.getOfferDeeplink()));
            entry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(entry));
            entry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(entry));
            entry.setCredentialConfigurationSupported();
            final String dpopNonce = wallet.collectDPoPNonce(entry);
            final String dpopKeyAttestation = KeyAttestation.forKey(wallet.getDpopPublicKey(), dpopNonce)
                    .signedByEd25519(signingKey, authority.getKid(), authority.getIssuerClaim())
                    .build();
            final String dpop = DpopProof.forRequest("POST", entry.getIssuerTokenUri().toString())
                    .nonce(dpopNonce)
                    .signedWith(wallet.getDpopKeyPair(), wallet.getDpopPublicKey())
                    .keyAttestation(dpopKeyAttestation)
                    .build();
            entry.setToken(wallet.collectTokenWithDPoP(entry, dpop));
            entry.generateHolderKeys(1);
            final String nonce = wallet.collectCNonce(entry);
            entry.setCNonce(nonce);
            final var holderKey = entry.getHolderPublicKeys().getFirst();
            final String attestation = KeyAttestation.forKey(holderKey, nonce)
                    .signedByEd25519(signingKey, authority.getKid(), authority.getIssuerClaim())
                    .build();
            entry.setProofsFromJwt(List.of(JwtProof.builder()
                    .credentialIssuerURI(entry.getIssuerMetadata().getCredentialIssuer())
                    .cNonce(nonce)
                    .keyPair(entry.getHolderKeyPairs().getFirst())
                    .publicJwk(holderKey)
                    .keyAttestation(attestation)
                    .build()));

            // When and Then
            CredentialResponseAssert.assertThat(wallet.postCredentialRequest(entry))
                    .hasCode(200);
            SdJwtBatchAssert.assertThat(entry.getIssuedCredentials())
                    .hasBatchSize(1)
                    .allHaveExactlyInAnyOrderDisclosures(subjectClaims);
            issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
        } finally {
            useIssuer(defaultIssuer);
        }
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-900",
            summary = "Bound SD-JWT credential issuance is rejected when key attestation signature is mismatched",
            description = """
                    This test validates that the issuer rejects a credential request when the key attestation JWT
                    is signed with a key that does not match the public key in the attestation authority's DID document.
                    The wallet must not receive any credential.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @DisableIfImageTag(
            issuer = {ImageTags.STABLE, ImageTags.RC},
            reason = "This feature is not available yet"
    )
    void boundNonDeferredCredential_whenKeyAttestationSignatureIsMismatched_thenIssuanceRejected() {
        // Given
        wallet.setMockAttestationAuthority(mockAttestationAuthority.withMismatchedSigningKey());
        final Map<String, Object> subjectClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        final String supportedMetadataId = CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT;

        // When
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(supportedMetadataId, subjectClaims);

        // Then - the issuer must reject the credential request because the attestation signature cannot be verified
        final HttpClientErrorException ex = assertThrows(HttpClientErrorException.class, () -> {
            wallet.collectOffer(toUri(offer.getOfferDeeplink()));
        });

        ApiErrorAssert.assertThat(ex)
                .hasStatus(400)
                .hasError("invalid_proof")
                .hasErrorDescription("Key attestation key is not supported or not matching the signature!");
    }

    @ParameterizedTest(name = "[{index}] key attestation with {0} iss claim")
    @EnumSource(AttestationIssuerClaim.class)
    @XrayTest(
            key = "EIDOMNI-1360",
            summary = "Generic Issuer ignores a missing or mismatched iss claim in key attestations",
            description = """
                    Given a valid key attestation signed by the trusted DID identified by its kid header,
                    while the iss claim is either absent or different from that DID.
                    When the wallet requests a bound SD-JWT credential.
                    Then the Generic Issuer trusts the signer identified by kid and issues the credential.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @DisableIfImageTag(
            issuer = {ImageTags.STABLE, ImageTags.RC},
            reason = "EIDOMNI-1360 requires centralized JWT validation in the Generic Issuer"
    )
    void boundNonDeferredCredential_whenKeyAttestationIssuerClaimIsIgnored_thenSuccess(
            final AttestationIssuerClaim issuerClaim
    ) {
        // Given
        wallet.setMockAttestationAuthority(
                mockAttestationAuthority.withIssuerClaim(issuerClaim.value())
        );
        final Map<String, Object> subjectClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        final String supportedMetadataId =
                CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT;
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                supportedMetadataId,
                subjectClaims
        );

        // When
        final WalletBatchEntry batchEntry = wallet.collectOffer(toUri(offer.getOfferDeeplink()));

        // Then
        SdJwtBatchAssert.assertThat(batchEntry.getIssuedCredentials())
                .hasBatchSize(CredentialConfigurationFixtures.BATCH_SIZE)
                .areUnique()
                .allHaveExactlyInAnyOrderDisclosures(subjectClaims);
    }

    @Test
    @XrayTest(
            key = "EIDOMNI-1361",
            summary = "Generic Issuer rejects key-attestation DIDs outside the swiyu Base Registry",
            description = """
                    Given a key attestation whose kid resolves to a reachable host outside the configured Base Registry allowlist.
                    When the wallet requests a bound SD-JWT credential.
                    Then the Generic Issuer rejects the proof before making any request to that host.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    @DisableIfImageTag(
            issuer = {ImageTags.STABLE, ImageTags.RC},
            reason = "EIDOMNI-1361 requires centralized JWT validation in the Generic Issuer"
    )
    @Disabled("Bug ticket : EIDOMNI-1416")
    void boundNonDeferredCredential_whenAttestationDidIsOutsideBaseRegistry_thenRejectedWithoutResolution() {
        // Given
        final URI registryEntry = URI.create(
                "https://%s/api/v1/did/%s".formatted(
                        UNTRUSTED_REGISTRY_HOST,
                        UUID.randomUUID()
                )
        );
        final MockAttestationAuthority externalAuthority = new MockAttestationAuthority(registryEntry);
        final String didDocumentPath = registryEntry.getPath() + "/did.jsonl";
        mockServices.replaceDidLog(externalAuthority.getDid(), externalAuthority.getDidLog());
        final IssuerHandle defaultIssuer = currentIssuer;
        final IssuerHandle issuerTrustingExternalAuthority = startIssuerTrusting(externalAuthority);

        try {
            useIssuer(issuerTrustingExternalAuthority);
            wallet.setMockAttestationAuthority(externalAuthority);

            final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(
                    CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT,
                    CredentialSubjectFixtures.completeEmployeeProfile()
            );
            final int requestsBefore = mockServerClient.retrieveRecordedRequests(
                    request()
                            .withMethod("GET")
                            .withPath(didDocumentPath)
            ).length;

            // When
            final HttpClientErrorException exception = assertThrows(
                    HttpClientErrorException.class,
                    () -> wallet.collectOffer(toUri(offer.getOfferDeeplink()))
            );

            // Then
            ApiErrorAssert.assertThat(exception)
                    .hasStatus(400)
                    .hasError("invalid_proof");
            assertThat(mockServerClient.retrieveRecordedRequests(
                    request()
                            .withMethod("GET")
                            .withPath(didDocumentPath)
            ))
                    .as("The Issuer must reject the DID before attempting resolution")
                    .hasSize(requestsBefore);
        } finally {
            issuerTrustingExternalAuthority.container().stop();
            useIssuer(defaultIssuer);
        }
    }

    private IssuerHandle startIssuerTrusting(final MockAttestationAuthority attestationAuthority) {
        final IssuerImageConfig isolatedImageConfig = IssuerVariant.DEFAULT.imageConfig(issuerImageConfig);
        isolatedImageConfig.setSurname(
                "attestation_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16)
        );

        final IssuerConfig isolatedIssuerConfig = EnvironmentConfig.createIssuerConfig(
                URI.create("https://%s/api/v1/did/%s".formatted(MOCKSERVER_HOST, UUID.randomUUID())),
                false,
                null
        );
        final String imageName = "%s:%s".formatted(
                isolatedImageConfig.getBaseImage(),
                isolatedImageConfig.getImageTag()
        );

        return issuerRuntimeFactory.start(new IssuerRuntimeFactory.StartRequest(
                IssuerVariant.DEFAULT,
                isolatedIssuerConfig,
                isolatedImageConfig,
                imageName,
                null,
                null,
                attestationAuthority
        ));
    }

    private enum AttestationIssuerClaim {
        MISSING(null),
        MISMATCHED("did:example:untrusted-attestation-issuer");

        private final String serializedClaim;

        AttestationIssuerClaim(final String serializedClaim) {
            this.serializedClaim = serializedClaim;
        }

        String value() {
            return serializedClaim;
        }
    }

}
