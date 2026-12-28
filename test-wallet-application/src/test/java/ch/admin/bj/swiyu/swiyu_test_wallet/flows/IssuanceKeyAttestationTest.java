package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialWithDeeplinkResponse;
import ch.admin.bj.swiyu.gen.verifier.model.ManagementResponse;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.EnvironmentConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerImageConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.IssuerMetadataFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.MockAttestationAuthority;
import ch.admin.bj.swiyu.swiyu_test_wallet.did_signing.DidSigningFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerRuntimeFactory;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.api_error.ApiErrorAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.sdjwt.SdJwtBatchAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.JwtProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletBatchEntry;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletProfile;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.KeyAttestation;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.JdkSignature;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.client.HttpClientErrorException;

import java.net.URI;
import java.text.ParseException;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.MOCKSERVER_HOST;
import static ch.admin.bj.swiyu.swiyu_test_wallet.mock.MockServices.UNTRUSTED_REGISTRY_HOST;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.mockserver.model.HttpRequest.request;

class IssuanceKeyAttestationTest extends BaseTest {

    @Autowired
    private IssuerRuntimeFactory issuerRuntimeFactory;

    @AfterEach
    void restoreDefaultAttestationAuthority() {
        wallet.setMockAttestationAuthority(mockAttestationAuthority);
    }

    @ParameterizedTest(name = "Attested issuance with {0}")
    @CsvSource({"Bearer,Bearer", "ES256,DPoP", "Ed25519,DPoP"})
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
    void boundNonDeferredCredential_whenKeyAttestationIsValid_thenSuccess(String protection, String tokenType) throws ParseException {
        assumeFalse("Ed25519".equals(protection) && "DPoP".equals(tokenType),
                "Issuer advertises only ES256 for DPoP and rejects Ed25519 at the token endpoint.");

        // Given
        useTokenProtection(protection);
        wallet.setMockAttestationAuthority(mockAttestationAuthority);
        final Map<String, Object> subjectClaims = CredentialSubjectFixtures.completeEmployeeProfile();
        final String supportedMetadataId = CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT;

        // When
        final CredentialWithDeeplinkResponse offer = issuerManager.createCredentialOffer(supportedMetadataId,
                subjectClaims);
        final WalletBatchEntry batchEntry = wallet.collectOffer(toUri(offer.getOfferDeeplink()));
        // Then
        assertThat(batchEntry.getToken().getTokenType())
                .isEqualToIgnoringCase(tokenType);
        assertThat(batchEntry.getLastRequestProofs()).hasSize(CredentialConfigurationFixtures.BATCH_SIZE);
        for (final var proof : batchEntry.getLastRequestProofs()) {
            final var header = SignedJWT.parse(proof).getHeader();
            final var attestation = SignedJWT.parse((String) header.getCustomParam("key_attestation"));
            assertThat(attestation.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
            assertThat(attestation.getHeader().getType().getType()).isEqualTo("key-attestation+jwt");
            assertThat(attestation.getHeader().getKeyID()).isEqualTo(mockAttestationAuthority.getKid());
            assertThat(attestation.getJWTClaimsSet().getIssuer()).isEqualTo(mockAttestationAuthority.getIssuerClaim());
            assertThat(JdkSignature.verifies(attestation, mockAttestationAuthority.getSigningPublicJwk())).isTrue();
        }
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
    void boundCredential_whenTrustedAuthoritySignsAttestationWithEd25519_thenIssued()
            throws JOSEException, ParseException {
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
            final var prepared = prepareAttestedRequest(offer.getOfferDeeplink(), authority, signingKey, signingKey);
            final var entry = prepared.entry();

            // When and Then
            CredentialResponseAssert.assertThat(wallet.postCredentialRequest(entry))
                    .hasCode(200);
            final var sent = SignedJWT.parse(entry.getLastRequestProofs().getFirst());
            assertThat(sent.getHeader().getCustomParam("key_attestation")).isEqualTo(prepared.attestation());
            for (final var compact : List.of(prepared.dpopAttestation(), prepared.attestation())) {
                final var token = SignedJWT.parse(compact);
                assertThat(token.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.Ed25519);
                assertThat(token.getHeader().getType().getType()).isEqualTo("key-attestation+jwt");
                assertThat(token.getHeader().getKeyID()).isEqualTo(authority.getKid());
                assertThat(token.getJWTClaimsSet().getIssuer()).isEqualTo(authority.getIssuerClaim());
                assertThat(JdkSignature.verifies(token, authority.getSigningPublicJwk())).isTrue();
            }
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

    @Test
    @XrayTest(key = "EIDOMNI-1781",
            summary = "An Ed25519 attestation signed by a different authority key cannot authorize issuance",
            description = """
                    Given the token request uses a valid attestation and the authority publishes an Ed25519 public key.
                    When a credential proof carries an attestation signed with a different Ed25519 key.
                    Then the Issuer rejects the proof and preserves the original offer state.
                    Deviation: Only the attestation signing key for the holder proof differs from the trusted key.
                    Spec: OID4VCI 1.0 §8 and Appendix D.1.
                    """)
    @Tag(ReportingTags.EDGE_CASE)
    @Tag(ReportingTags.UCI_I1A_CREATE_VERIFIABLE_CREDENTIALS)
    void credentialRequest_whenEd25519AttestationKeyIsWrong_thenNoCredentialIsIssued() throws Exception {
        // Given
        final var trusted = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var other = new OctetKeyPairGenerator(Curve.Ed25519).generate();
        final var authority = MockAttestationAuthority.withEd25519SigningKey(DidSigningFixtures.registryEntry(), trusted);
        mockServices.registerAttestationAuthority(authority);
        final var previous = currentIssuer;
        final var issuer = startIssuerTrusting(authority);
        try (var _ = issuer.container()) {
            useIssuer(issuer);
            wallet.setProfile(WalletProfile.swiss());
            final var offer = issuerManager.createCredentialOffer(
                    CredentialConfigurationFixtures.UNIVERSITY_EXAMPLE_HIGH_KEY_ATTESTATION_REQUIRED_SD_JWT,
                    CredentialSubjectFixtures.completeEmployeeProfile());
            final var prepared = prepareAttestedRequest(offer.getOfferDeeplink(), authority, trusted, other);
            final var before = issuerManager.getStatusById(offer.getManagementId()).getStatus();
            final var invalid = SignedJWT.parse(prepared.attestation());
            assertThat(JdkSignature.verifies(invalid, other.toPublicJWK())).isTrue();
            assertThat(JdkSignature.verifies(invalid, authority.getSigningPublicJwk())).isFalse();

            // When
            final var error = assertThrows(HttpClientErrorException.class,
                    () -> wallet.postCredentialRequest(prepared.entry()));

            // Then
            ApiErrorAssert.assertThat(error).hasStatus(400).hasError("invalid_proof")
                    .hasErrorDescription("Key attestation key is not supported or not matching the signature!");
            assertThat(prepared.entry().getIssuedCredentials()).isEmpty();
            assertThat(issuerManager.getStatusById(offer.getManagementId()).getStatus()).isEqualTo(before);
        } finally {
            useIssuer(previous);
        }
    }

    private record AttestedRequest(WalletBatchEntry entry, String dpopAttestation, String attestation) { }

    private AttestedRequest prepareAttestedRequest(final String deeplink, final MockAttestationAuthority authority,
                                                   final OctetKeyPair dpopSigningKey,
                                                   final OctetKeyPair attestationSigningKey) {
        final var entry = new WalletBatchEntry(wallet);
        entry.receiveDeepLinkAndValidateIt(toUri(deeplink));
        entry.setIssuerWellKnownConfiguration(wallet.getIssuerWellKnownConfiguration(entry));
        entry.setIssuerMetadata(wallet.getIssuerWellKnownMetadata(entry));
        entry.setCredentialConfigurationSupported();
        final String dpopNonce = wallet.collectDPoPNonce(entry);
        final String dpopKeyAttestation = KeyAttestation.forKey(wallet.getDpopPublicKey(), dpopNonce)
                .signedByEd25519(dpopSigningKey, authority.getKid(), authority.getIssuerClaim())
                .build();
        final String dpop = wallet.dpopProof("POST", entry.getIssuerTokenUri().toString())
                .nonce(dpopNonce)
                .keyAttestation(dpopKeyAttestation)
                .build();
        entry.setToken(wallet.collectTokenWithDPoP(entry, dpop));
        entry.generateHolderKeys(1);
        final String nonce = wallet.collectCNonce(entry);
        entry.setCNonce(nonce);
        final var holderKey = entry.getHolderPublicKeys().getFirst();
        final String attestation = KeyAttestation.forKey(holderKey, nonce)
                .signedByEd25519(attestationSigningKey, authority.getKid(), authority.getIssuerClaim())
                .build();
        entry.setProofsFromJwt(List.of(JwtProof.builder()
                .credentialIssuerURI(entry.getIssuerMetadata().getCredentialIssuer())
                .cNonce(nonce)
                .keyPair(entry.getHolderKeyPairs().getFirst())
                .publicJwk(holderKey)
                .keyAttestation(attestation)
                .build()));
        return new AttestedRequest(entry, dpopKeyAttestation, attestation);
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
                IssuerMetadataFixtures.signingMetadata(true, "ES256"),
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
