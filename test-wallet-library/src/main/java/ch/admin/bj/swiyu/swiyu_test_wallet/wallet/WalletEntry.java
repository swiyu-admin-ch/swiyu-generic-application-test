package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import com.nimbusds.jose.JOSEException;
import ch.admin.bj.swiyu.gen.issuer.model.IssuerMetadata;
import ch.admin.bj.swiyu.gen.issuer.model.OAuthAuthorizationServerMetadata;
import ch.admin.bj.swiyu.gen.issuer.model.OAuthToken;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.ECCryptoSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JsonConverter;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.security.KeyPair;
import java.util.Map;
import java.util.UUID;

import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.toUri;
import static ch.admin.bj.swiyu.swiyu_test_wallet.util.PathSupport.splitQuery;
import static org.assertj.core.api.AssertionsForClassTypes.assertThat;

@Getter
@Setter
@Slf4j
// One issuance context retains the protocol artifacts needed across its successive requests.
public class WalletEntry {
    public static final String ISSUER_METADATA_NOT_SET = "issuer metadata is not set.";
    public static final String CREDENTIAL_OFFER_NOT_SET = "credential offer not set.";
    protected final Wallet wallet;
    private final KeyPair keyPair;
    private final ECKey proofPublicJwk;
    private URI issuerVCDeepLink;
    private CredentialOffer credentialOffer;
    private Map<String, Object> credentialConfigurationsSupported;
    private OAuthAuthorizationServerMetadata issuerWellKnownConfiguration;
    private JsonNode issuerWellKnownConfigurationRaw;
    private OAuthToken token;
    private IssuerMetadata issuerMetadata;
    private JsonNode issuerMetadataRaw;
    private JsonObject credentialConfigurationSupported;
    private String issuerSdJwt;
    private RSAKey encrypterJwk;
    private JsonNode vctDetails;
    private UUID transactionId;
    private ECKey ephemeralEncryptionKey;
    private CredentialResponse credentialResponse;
    private String cNonce;
    private String transactionCode;

    public WalletEntry(final Wallet wallet) {
        this.wallet = wallet;
        keyPair = ECCryptoSupport.generateECKeyPair();
        proofPublicJwk = new ECKey.Builder(Curve.P_256, (java.security.interfaces.ECPublicKey) keyPair.getPublic())
                .keyID("key-a")
                .build();
    }

    public void setCredentialConfigurationSupported() {
        credentialConfigurationSupported = JsonParser.parseString(offeredConfiguration().toString()).getAsJsonObject();
    }

    JsonNode selectedConfiguration() {
        if (issuerMetadataRaw == null && credentialConfigurationSupported != null) {
            return JsonConverter.toJsonNode(credentialConfigurationSupported.toString());
        }
        return offeredConfiguration();
    }

    private JsonNode offeredConfiguration() {
        if (issuerMetadata == null) {
            throw new IllegalStateException(ISSUER_METADATA_NOT_SET);
        }
        if (credentialOffer == null) {
            throw new IllegalStateException(CREDENTIAL_OFFER_NOT_SET);
        }
        final String configurationId = credentialOffer.getCredentialConfiguraionId();
        // The generated DTO fills absent optional arrays with empty lists. Preserve the wire representation.
        final var configurations = issuerMetadataRaw == null
                ? new ObjectMapper().valueToTree(issuerMetadata.getCredentialConfigurationsSupported())
                : issuerMetadataRaw.path("credential_configurations_supported");
        final var config = configurations.path(configurationId);
        if (!config.isObject()) {
            throw new IllegalStateException("Offered credential configuration is not advertised: " + configurationId);
        }
        return config;
    }

    public void receiveDeepLinkAndValidateIt(URI deepLink) {
        if (this.issuerVCDeepLink != null)
            throw new IllegalStateException("wallet entry already used.");

        final var parameters = splitQuery(deepLink);
        final String credentialOfferContent = parameters.get("credential_offer");
        if (credentialOfferContent == null || credentialOfferContent.isBlank()) {
            throw new IllegalArgumentException("A by-value credential_offer is required by the Swiss issuance profile");
        }
        final var offer = new CredentialOffer(credentialOfferContent);
        assertThat(offer.getCredentialIssuerUriAsString()).isNotNull();
        assertThat(offer.getPreAuthorizedCode()).isNotNull();
        credentialOffer = offer;
        issuerVCDeepLink = deepLink;
    }
    public URI getIssuerTokenUri() {
        if (issuerWellKnownConfiguration == null) {
            throw new IllegalStateException("issuer well known configuration not set.");
        }

        return toUri(issuerWellKnownConfiguration.getTokenEndpoint());
    }

    public String getPreAuthorizedCode() {
        if (credentialOffer == null) {
            throw new IllegalStateException(CREDENTIAL_OFFER_NOT_SET);
        }

        return credentialOffer.getPreAuthorizedCode();
    }

    public URI getIssuerUri() {
        if (credentialOffer == null) {
            throw new IllegalStateException(CREDENTIAL_OFFER_NOT_SET);
        }

        return credentialOffer.getCredentialIssuerUri();
    }
    public URI getIssuerCredentialUri() {
        if (issuerMetadata == null) {
            throw new IllegalStateException(ISSUER_METADATA_NOT_SET);
        }

        return toUri(issuerMetadata.getCredentialEndpoint());
    }

    public URI getIssuerDeferredCredentialUri() {
        if (issuerMetadata == null) {
            throw new IllegalStateException(ISSUER_METADATA_NOT_SET);
        }

        return toUri(issuerMetadata.getDeferredCredentialEndpoint());
    }

    public OAuthToken getToken() {
        if (token == null) {
            throw new IllegalStateException("token not set.");
        }

        return token;
    }

    public String getVerifiableCredential() {
        if (issuerSdJwt == null) {
            throw new IllegalStateException("verifiable credential not set.");
        }

        return issuerSdJwt;
    }
    public void generateEphemeralEncryptionKey() {
        try {
            final ECKey key = new ECKeyGenerator(Curve.P_256)
                    .algorithm(JWEAlgorithm.ECDH_ES)
                    .keyUse(KeyUse.ENCRYPTION)
                    .generate();
            this.setEphemeralEncryptionKey(key);
        } catch (JOSEException e) {
            throw new IllegalStateException("Error during ephemeral encryption key", e);
        }
    }
}
