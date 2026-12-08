package ch.admin.bj.swiyu.swiyu_test_wallet.flows;

import app.getxray.xray.junit.customjunitxml.annotations.XrayTest;
import ch.admin.bj.swiyu.gen.issuer.model.ConfigurationOverride;
import ch.admin.bj.swiyu.gen.issuer.model.CreateCredentialOfferRequest;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialOfferMetadataDto;
import ch.admin.bj.swiyu.gen.issuer.model.CredentialStatusType;
import ch.admin.bj.swiyu.gen.verifier.model.ConfigurationOverrideDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.gen.verifier.model.VerificationStatus;
import ch.admin.bj.swiyu.swiyu_test_wallet.BaseTest;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.ImageTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseIssuers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.UseVerifiers;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierVariant;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialConfigurationFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.fixture.CredentialSubjectFixtures;
import ch.admin.bj.swiyu.swiyu_test_wallet.junit.DisableIfImageTag;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponseAssert;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.reporting.ReportingTags;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.UseWallet;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.CredentialEvaluationAssert.assertEvaluation;
import static ch.admin.bj.swiyu.swiyu_test_wallet.test_support.verification_result.TokenStatusListValues.VALID;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequests.DEFAULT_CREDENTIAL_ID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockserver.model.HttpRequest.request;

@UseIssuers(IssuerVariant.MULTI_SIGNING_KEYS)
@UseVerifiers(VerifierVariant.MULTI_SIGNING_KEYS)
@UseWallet(dpop = true, encryption = true)
@DisableIfImageTag(issuer = {ImageTags.STABLE, ImageTags.RC, ImageTags.STAGING},
        verifier = {ImageTags.STABLE, ImageTags.RC, ImageTags.STAGING},
        reason = "Requires both component images with configured multiple signing identities")
class DualSigningIdentityInteroperabilityE2ETest extends BaseTest {

    @Test
    @XrayTest(key = "EIDOMNI-1690",
            summary = "Issuer and Verifier complete a protected journey using their configured alternative identities",
            description = """
                    Given both components have a separate configured migration identity and the Business Issuer
                    selects its matching status-list and credential signing methods.
                    When the Wallet collects the genuine credential and presents it to a signed encrypted request
                    from the configured migration Verifier identity.
                    Then the actual published list, issued credential and Request Object identify their corresponding
                    configured keys and the successful verification returns the expected data and VALID status.
                    Spec: Swiss anchor profile JWT Validation with cryptographic keys from DIDs;
                    Swiss VC profile TSL section 5.1; OID4VP 1.0 sections 5 and 8.3.1;
                    product ConfigurationOverride and ConfigurationOverrideDto management contracts.
                    """)
    @Tag(ReportingTags.HAPPY_PATH)
    @Tag(ReportingTags.UCI_I1_ISSUING_VERIFIABLE_CREDENTIALS)
    @Tag(ReportingTags.UCV_O1A_CREATE_SIGNED_REQUEST_OBJECT)
    @Tag(ReportingTags.UCV_O2_SUBMIT_VERIFICATION_PRESENTATION)
    @SuppressWarnings("PMD.ControlFlowInTest") // Restore the active default registry list even if a check fails.
    void signingIdentities_whenBothAlternativesAreConfigured_thenProtectedJourneyUsesMatchingKeys() throws Exception {
        // Given
        final var alternativeIssuer = issuerConfig.getAdditionalSigningIdentities().getFirst();
        final var alternativeVerifier = verifierConfig.getAdditionalSigningIdentities().getFirst();
        final var originalList = getCurrentStatusList();
        final var claims = CredentialSubjectFixtures.completeEmployeeProfile();
        final var list = issuerManager.createStatusList(10000, 2, new ConfigurationOverride()
                .issuerDid(alternativeIssuer.getIssuerDid()).verificationMethod(alternativeIssuer.getIssuerAuthKeyId()));
        mockServices.setCurrentStatusList(alternativeIssuer.getIssuerDid(), list.getStatusRegistryUrl());
        try {
            // Observe the actual signed upload (the local registry re-signs the public retrieved token).
            final SignedJWT published = publishedStatusList(list.getStatusRegistryUrl());
            assertThat(published.getHeader().getKeyID()).isEqualTo(alternativeIssuer.getIssuerAuthKeyId());
            assertThat(published.verify(new ECDSAVerifier(JWK.parseFromPEMEncodedObjects(
                    alternativeIssuer.getIssuerAuthKeyPemString()).toECKey().toPublicJWK()))).isTrue();

            final var offer = issuerManager.createCredential(new CreateCredentialOfferRequest()
                    .metadataCredentialSupportedId(List.of(CredentialConfigurationFixtures.BOUND_EXAMPLE_SD_JWT))
                    .credentialSubjectData(claims).credentialMetadata(new CredentialOfferMetadataDto().deferred(false))
                    .offerValiditySeconds(86400).statusLists(List.of(list.getStatusRegistryUrl()))
                    .configurationOverride(new ConfigurationOverride().issuerDid(alternativeIssuer.getIssuerDid())
                            .verificationMethod(alternativeIssuer.getIssuerAssertKeyId())));
            final var entry = wallet.collectOffer(toUri(offer.getOfferDeeplink()), 1);
            CredentialResponseAssert.assertThat(entry.getCredentialResponse()).hasCode(200).isResponseEncrypted();
            issuerManager.verifyStatus(offer.getManagementId(), CredentialStatusType.ISSUED);
            final String issuedJwt = entry.getVerifiableCredential(0).split("~", 2)[0];
            final var issued = SignedJWT.parse(issuedJwt);
            assertThat(issued.getHeader().getKeyID()).isEqualTo(alternativeIssuer.getIssuerAssertKeyId());
            assertThat(issued.verify(new ECDSAVerifier(JWK.parseFromPEMEncodedObjects(
                    alternativeIssuer.getIssuerAssertKeyPemString()).toECKey().toPublicJWK()))).isTrue();
            assertThat(JwtSupport.decodePayloadToJsonNode(issuedJwt).path("status").path("status_list").path("uri").asString())
                    .isEqualTo(list.getStatusRegistryUrl());

            // When: the Business Verifier selects its own configured alternative, not a synthetic unregistered DID.
            final var verification = verifierManager.verificationRequest().acceptedIssuerDid(alternativeIssuer.getIssuerDid())
                    .withDCQL().jwtSecure().encrypted().configurationOverride(new ConfigurationOverrideDto()
                            .verifierDid(alternativeVerifier.getVerifierDid())
                            .verificationMethod(alternativeVerifier.getVerifierAuthKeyId())).createManagementResponse();
            final var jar = SignedJWT.parse(wallet.getVerificationDetailSigned(verification.getVerificationDeeplink()));
            assertThat(jar.getHeader().getKeyID()).isEqualTo(alternativeVerifier.getVerifierAuthKeyId());
            assertThat(jar.verify(new ECDSAVerifier(JWK.parseFromPEMEncodedObjects(
                    alternativeVerifier.getVerifierAuthKeyPemString()).toECKey().toPublicJWK()))).isTrue();
            final RequestObject requestObject = JsonMapper.builder().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                    .build().readValue(jar.getPayload().toString(), RequestObject.class);
            assertThat(requestObject.getClientId()).isEqualTo("decentralized_identifier:" + alternativeVerifier.getVerifierDid());
            wallet.respondToVerification(requestObject, entry.createSelectiveDisclosurePresentationForSdJwtIndex(0, requestObject));

            // Then
            final var result = verifierManager.verifyState(verification.getId(), VerificationStatus.SUCCESS);
            assertEvaluation(result, DEFAULT_CREDENTIAL_ID, true, VALID);
            assertThat(result.getWalletResponse().getDcqlResponse())
                    .isEqualTo(Map.of(DEFAULT_CREDENTIAL_ID, Map.of("name", List.of(claims.get("name")))));
        } finally {
            issuerManager.useStatusList(originalList);
            setCurrentStatusList(originalList);
        }
    }

    private SignedJWT publishedStatusList(final String registryUrl) throws ParseException {
        final String path = URI.create(registryUrl).getPath();
        final String id = path.substring(path.lastIndexOf('/') + 1).replaceFirst("\\.jwt$", "");
        final var uploads = mockServerClient.retrieveRecordedRequests(request().withMethod("PUT")
                .withPath("/api/v[12]/status/business-entities/.*/status-list-entries/" + Pattern.quote(id)));
        assertThat(uploads).isNotEmpty();
        final String body = uploads[uploads.length - 1].getBodyAsString();
        return SignedJWT.parse(body.contains(".") ? body : new String(Base64.getDecoder().decode(body), StandardCharsets.UTF_8));
    }
}
