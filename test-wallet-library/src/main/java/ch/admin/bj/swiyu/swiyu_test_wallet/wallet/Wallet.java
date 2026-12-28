package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.issuer.model.IssuerMetadata;
import ch.admin.bj.swiyu.gen.issuer.model.NonceResponse;
import ch.admin.bj.swiyu.gen.issuer.model.OAuthAuthorizationServerMetadata;
import ch.admin.bj.swiyu.gen.issuer.model.OAuthToken;
import ch.admin.bj.swiyu.gen.verifier.model.DcqlQueryDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.MockAttestationAuthority;
import ch.admin.bj.swiyu.swiyu_test_wallet.config.TrustConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.IssuerHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.environment.VerifierHandle;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.IssuerConfig;
import ch.admin.bj.swiyu.swiyu_test_wallet.issuer.ServiceLocationContext;
import ch.admin.bj.swiyu.swiyu_test_wallet.test_support.credential_response.CredentialResponse;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.verifier.VerificationRequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.DpopProof;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.DPoPSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.crypto.TrustedWalletSigner;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HeldCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.WalletCredentialSelector;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClient;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The fake Wallet of the Holder: it follows the specification as its {@link WalletProfile} says and can be made to deviate
 * on purpose through the artefact builders in {@code wallet.artefact}.
 *
 * <p>It holds the Wallet's settings and key material. What it says to a Credential Issuer (OID4VCI) is done by
 * {@link CredentialIssuerClient}, what it says to a Verifier (OID4VP) by {@link VerifierClient}; the methods below are the
 * journeys the tests call and delegate to them. The credentials it receives are in the {@link WalletBatchEntry} each
 * collection returns ({@link WalletBatchEntry#heldCredentials()}).
 */
@Getter
@Setter
// The test-facing Wallet facade exposes both protocol journeys while clients own their implementation.
@SuppressWarnings({"PMD.CouplingBetweenObjects", "PMD.ExcessivePublicCount"})
public class Wallet {

    public static final String BEARER_PREFIX = "Bearer ";
    public static final String APPLICATION_JWT = "application/jwt";
    public static final String GRANT_TYPE = "grant_type";
    public static final String CREDENTIAL = "credential";
    public static final String CREDENTIALS = "credentials";
    public static final String TRANSACTION_ID = "transaction_id";
    public static final String SWIYU_API_VERSION_HEADER = "SWIYU-API-Version";
    public static final String REFRESH_TOKEN = "refresh_token";
    public static final String VP_TOKEN = "vp_token";
    public static final String STATE = "state";
    public static final String DPOP = "DPoP";
    public static final String TRANSACTION_CODE = "tx_code";

    private final RestClient restClient;
    private ServiceLocationContext issuerContext;
    private ServiceLocationContext verifierContext;

    private WalletProfile profile = WalletProfile.unprotected();
    @Getter(AccessLevel.NONE)
    private final CredentialIssuerClient credentialIssuer = new CredentialIssuerClient(this);
    @Getter(AccessLevel.NONE)
    private final VerifierClient verifier = new VerifierClient(this);
    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    private JWK dpopKey = DPoPSupport.generateKey(JWSAlgorithm.ES256);
    private MockAttestationAuthority mockAttestationAuthority;
    private TrustConfig trustConfig;
    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    private Map<String, TrustedWalletSigner> issuerSigners = Map.of();
    // A role-specific trust pin takes precedence over the Issuer fixture's assertion keys.
    private TrustedWalletSigner trustedIssuerMetadataSigner;
    // The credential signing key is independently established; it need not be the metadata signing key.
    private TrustedWalletSigner trustedCredentialSigner;
    // Resolve the authentication key independently of any public key embedded in the Request Object.
    private Function<String, TrustedWalletSigner> verifierSignerResolver = kid -> {
        throw new IllegalStateException("No trusted Verifier key resolver configured");
    };

    public Wallet(RestClient restClient, ServiceLocationContext issuerContext, ServiceLocationContext verifierContext) {
        this.restClient = restClient;
        this.issuerContext = issuerContext;
        this.verifierContext = verifierContext;
    }

    public Wallet(RestClient restClient, ServiceLocationContext issuerContext, ServiceLocationContext verifierContext, boolean useEncryption) {
        this(restClient, issuerContext, verifierContext);
        this.profile = profile.withEncryption(useEncryption);
    }

    public boolean isUseEncryption() {
        return profile.encryption();
    }

    public void setUseEncryption(final boolean useEncryption) {
        profile = profile.withEncryption(useEncryption);
    }

    public boolean isUseDPoP() {
        return profile.dpop();
    }

    public void setUseDPoP(final boolean useDPoP) {
        profile = profile.withDpop(useDPoP);
    }

    public boolean isSignedMetadataPreferred() {
        return profile.signedMetadataPreferred();
    }

    public void setSignedMetadataPreferred(final boolean signedMetadataPreferred) {
        profile = profile.withSignedMetadataPreferred(signedMetadataPreferred);
    }

    public String getCredentialRequestEncryptionEnc() {
        return profile.credentialRequestEncryptionEnc();
    }

    public void setCredentialRequestEncryptionEnc(final String enc) {
        profile = profile.withCredentialRequestEncryptionEnc(enc);
    }

    public String getCredentialResponseEncryptionEnc() {
        return profile.credentialResponseEncryptionEnc();
    }

    public void setCredentialResponseEncryptionEnc(final String enc) {
        profile = profile.withCredentialResponseEncryptionEnc(enc);
    }

    public Wallet useIssuer(final IssuerHandle issuer) {
        final var config = issuer.config();
        issuerSigners = Stream.concat(Stream.of(config), config.getAdditionalSigningIdentities().stream())
                .collect(Collectors.toUnmodifiableMap(IssuerConfig::getIssuerAssertKeyId,
                        identity -> new TrustedWalletSigner(identity.getIssuerAssertKeyId(), identity.getKeyPair().getPublic())));
        return useIssuer(issuer.serviceLocation());
    }

    TrustedWalletSigner issuerSigner(String jwt, TrustedWalletSigner pinned) {
        if (pinned != null) {
            return pinned;
        }
        final var kid = JwtSupport.parse(jwt).getHeader().getKeyID();
        final var signer = kid == null ? null : issuerSigners.get(kid);
        if (signer == null) {
            throw new IllegalStateException("No trusted Issuer signing key for the signed document");
        }
        return signer;
    }

    public Wallet useIssuer(final ServiceLocationContext issuerContext) {
        this.issuerContext = issuerContext;
        return this;
    }

    public Wallet useVerifier(final VerifierHandle verifier) {
        return useVerifier(verifier.serviceLocation());
    }

    public Wallet useVerifier(final ServiceLocationContext verifierContext) {
        this.verifierContext = verifierContext;
        return this;
    }

    public Wallet useComponents(final IssuerHandle issuer, final VerifierHandle verifier) {
        return useIssuer(issuer).useVerifier(verifier);
    }

    public WalletBatchEntry createWalletBatchEntry() {
        return new WalletBatchEntry(this);
    }

    /** Select a DPoP key before collecting an offer. Its algorithm is independent of the holder proof. */
    public void useDpopAlgorithm(JWSAlgorithm algorithm) {
        if (!dpopKey.getAlgorithm().equals(algorithm)) {
            dpopKey = DPoPSupport.generateKey(algorithm);
        }
        setUseDPoP(true);
    }

    public JWK getDpopPublicKey() {
        return dpopKey.toPublicJWK();
    }

    public DpopProof.Builder dpopProof(String method, String uri) {
        return DpopProof.forRequest(method, uri).signedWith(dpopKey);
    }

    public String createDpopProof(String uri, String nonce, String token) {
        return dpopProof("POST", uri).nonce(nonce).accessToken(token).build();
    }

    public String createDpopProof(String uri, String nonce) {
        return createDpopProof(uri, nonce, null);
    }

    public String getIssuerTokenUri(WalletEntry walletEntry) {
        return walletEntry.getIssuerTokenUri().toString();
    }

    public String getIssuerCredentialUri(WalletEntry walletEntry) {
        return walletEntry.getIssuerCredentialUri().toString();
    }

    // ---- Protocol journeys: the OID4VCI and OID4VP clients do the work ----

    public WalletBatchEntry collectTransactionIdFromDeferredOffer(final URI issuerDeepLink) {
        return credentialIssuer.collectTransactionIdFromDeferredOffer(issuerDeepLink);
    }

    public WalletBatchEntry collectTransactionIdFromDeferredOffer(final WalletBatchEntry walletBatchEntry, final URI issuerDeepLink) {
        return credentialIssuer.collectTransactionIdFromDeferredOffer(walletBatchEntry, issuerDeepLink);
    }

    public OAuthAuthorizationServerMetadata getIssuerWellKnownConfiguration(WalletEntry walletEntry) {
        return credentialIssuer.getIssuerWellKnownConfiguration(walletEntry);
    }

    public IssuerMetadata getIssuerWellKnownMetadata(WalletEntry walletEntry) {
        return credentialIssuer.getIssuerWellKnownMetadata(walletEntry);
    }

    public OAuthToken collectToken(WalletEntry walletEntry) {
        return credentialIssuer.collectToken(walletEntry);
    }

    public ResponseEntity<NonceResponse> collectNonce(WalletEntry walletEntry) {
        return credentialIssuer.collectNonce(walletEntry);
    }

    public String collectCNonce(WalletEntry walletEntry) {
        return credentialIssuer.collectCNonce(walletEntry);
    }

    public List<String> getVerifiableCredentialFromIssuer(final WalletBatchEntry batchEntry) {
        return credentialIssuer.getVerifiableCredentialFromIssuer(batchEntry);
    }

    public CredentialResponse getCredentialFromTransactionId(WalletBatchEntry walletBatchEntry) {
        return credentialIssuer.getCredentialFromTransactionId(walletBatchEntry);
    }

    public CredentialResponse renewedCredentials(WalletBatchEntry batchEntry) {
        return credentialIssuer.renewedCredentials(batchEntry);
    }

    public WalletBatchEntry collectOffer(final URI offerDeepLink) {
        return credentialIssuer.collectOffer(offerDeepLink);
    }

    public WalletBatchEntry collectOffer(final URI offerDeepLink, final Integer count) {
        return credentialIssuer.collectOffer(offerDeepLink, count);
    }

    public WalletBatchEntry collectOffer(final WalletBatchEntry entry, final URI offerDeepLink) {
        return credentialIssuer.collectOffer(entry, offerDeepLink);
    }

    public WalletBatchEntry collectOffer(final WalletBatchEntry entry, final URI offerDeepLink, final Integer count) {
        return credentialIssuer.collectOffer(entry, offerDeepLink, count);
    }

    /** Prepare issuance through the Token Request, leaving the Credential Request to the scenario. */
    public WalletBatchEntry receiveOfferAndCollectToken(final URI offerDeepLink, final Integer count) {
        return credentialIssuer.receiveOfferAndCollectToken(createWalletBatchEntry(), offerDeepLink, count);
    }

    public CredentialResponse postCredentialRequest(final WalletBatchEntry walletEntry, final String dpopProofOverride) {
        return credentialIssuer.postCredentialRequest(walletEntry, dpopProofOverride);
    }

    public CredentialResponse postCredentialRequest(final WalletBatchEntry walletEntry) {
        return credentialIssuer.postCredentialRequest(walletEntry);
    }

    String resolveCredentialResponseEncryptionEnc(final List<String> supportedEncValues) {
        return credentialIssuer.resolveCredentialResponseEncryptionEnc(supportedEncValues);
    }

    public String collectDPoPNonce(WalletEntry walletEntry) {
        return credentialIssuer.collectDPoPNonce(walletEntry);
    }

    public OAuthToken collectTokenWithDPoP(WalletEntry walletEntry, String doPProof) {
        return credentialIssuer.collectTokenWithDPoP(walletEntry, doPProof);
    }

    /** Sends a deliberately non-conformant DPoP proof so the test can observe the Issuer's response. */
    public OAuthToken collectTokenWithCustomDPoP(WalletEntry entry, String proof) {
        return credentialIssuer.collectTokenWithCustomDPoP(entry, proof);
    }

    public OAuthToken collectRefreshTokenWithDPoP(WalletEntry walletEntry, String doPProof) {
        return credentialIssuer.collectRefreshTokenWithDPoP(walletEntry, doPProof);
    }

    public OAuthToken refreshTokenWithDPoP(WalletEntry walletEntry, String doPProof) {
        return credentialIssuer.refreshTokenWithDPoP(walletEntry, doPProof);
    }

    public void postCredentialRequestWithCustomDPoP(WalletBatchEntry batchEntry, String customDpopProof, URI credentialUri) {
        credentialIssuer.postCredentialRequestWithCustomDPoP(batchEntry, customDpopProof, credentialUri);
    }

    public String generateDpopForCredentialEndpoint(final WalletEntry walletEntry) {
        return credentialIssuer.generateDpopForCredentialEndpoint(walletEntry);
    }

    public VerificationRequestObject getVerificationDetails(String verificationDeeplink) {
        return new VerificationRequestObject.Signed(getVerificationDetailSigned(verificationDeeplink));
    }

    /** Verify the Verifier signature and client_id before the Wallet uses any presentation parameters. */
    public RequestObject getVerificationRequestObject(String verificationDeeplink) {
        return verifier.getVerificationRequestObject(verificationDeeplink);
    }

    public VerifiedVerificationRequest getVerifiedVerificationRequest(String deeplink, TrustedWalletSigner signer) {
        return verifier.getVerifiedVerificationRequest(deeplink, signer);
    }

    /** Match a credential from the holder's inventory, then create only the requested disclosures and key binding. */
    public String createMatchingPresentation(VerifiedVerificationRequest request, List<HeldCredential> inventory) {
        return WalletCredentialSelector.createPresentation(request, inventory);
    }

    public ResponseEntity<String> respondToVerifiedRequest(VerifiedVerificationRequest request, String presentation) {
        return verifier.respondToVerifiedRequest(request, presentation);
    }

    /** Inspect the signed JWT after signature verification, including in tests of tenant claim overrides. */
    public String getVerificationDetailSigned(String verificationDeeplink) {
        return verifier.getVerificationDetailSigned(verificationDeeplink);
    }

    public Optional<URI> respondToVerification(RequestObject requestObject, String token) {
        return verifier.respondToVerification(requestObject, token);
    }

    public ResponseEntity<String> respondToVerificationWithVpTokens( final RequestObject requestObject, final List<String> tokens ) {
        return verifier.respondToVerificationWithVpTokens(requestObject, tokens);
    }

    DcqlQueryDto resolveVerificationQuery(final RequestObject requestObject) {
        return verifier.resolveVerificationQuery(requestObject);
    }

    public Optional<URI> respondToVerificationWithError( final RequestObject requestObject, final String error, final String errorDescription ) {
        return verifier.respondToVerificationWithError(requestObject, error, errorDescription);
    }

    public Optional<URI> respondToVerificationWithError( final URI responseUri, final String state, final String error, final String errorDescription ) {
        return verifier.respondToVerificationWithError(responseUri, state, error, errorDescription);
    }

    /** Prepares an offer without sending its Credential Request, for deliberate request mutations. */
    public WalletBatchEntry prepareOffer(final URI offerDeepLink) {
        return credentialIssuer.prepareOffer(offerDeepLink);
    }

    public String createCredentialRequestPayload(final WalletBatchEntry walletEntry) {
        return credentialIssuer.createCredentialRequestPayload(walletEntry);
    }

    public String encryptCredentialRequestPayload(final WalletEntry walletEntry, final String requestJson) {
        return credentialIssuer.encryptCredentialRequestPayload(walletEntry, requestJson);
    }

    public ResponseEntity<String> postCredentialRequestWithCustomPayload(
            final WalletBatchEntry walletEntry,
            final String requestPayload
    ) {
        return credentialIssuer.postCredentialRequestWithCustomPayload(walletEntry, requestPayload);
    }

    public ResponseEntity<String> postCredentialRequestWithEncryptedPayload(
            final WalletBatchEntry walletEntry,
            final String encryptedPayload
    ) {
        return credentialIssuer.postCredentialRequestWithEncryptedPayload(walletEntry, encryptedPayload);
    }

    public ResponseEntity<String> respondToVerificationWithEncryptedPayload(
            final RequestObject requestObject,
            final String payload
    ) {
        return verifier.respondToVerificationWithEncryptedPayload(requestObject, payload);
    }

    public ResponseEntity<String> postEncryptedVerificationResponse(
            final RequestObject requestObject,
            final String encryptedPayload
    ) {
        return verifier.postEncryptedVerificationResponse(requestObject, encryptedPayload);
    }

    public String encryptVerificationResponsePayload(final RequestObject requestObject, final String payload) {
        return verifier.encryptVerificationResponsePayload(requestObject, payload);
    }

    public String createVerificationErrorPayload(
            final RequestObject requestObject,
            final String error,
            final String errorDescription
    ) {
        return verifier.createVerificationErrorPayload(requestObject, error, errorDescription);
    }
}
