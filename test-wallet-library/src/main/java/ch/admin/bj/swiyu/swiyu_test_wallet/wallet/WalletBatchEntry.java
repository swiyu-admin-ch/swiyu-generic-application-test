package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.verifier.model.DcqlClaimDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.ECCryptoSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HeldCredential;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential.HolderKey;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jose.util.JSONObjectUtils;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;

import java.security.KeyPair;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

@Slf4j
@Getter
@Setter
public class WalletBatchEntry extends WalletEntry {

    private final List<KeyPair> holderKeyPairs = new ArrayList<>();
    private final List<ECKey> holderPublicKeys = new ArrayList<>();
    private final List<JwtProof> proofs = new ArrayList<>();
    @Setter(lombok.AccessLevel.NONE)
    private List<String> lastRequestProofs = List.of();
    @Getter(lombok.AccessLevel.NONE)
    @Setter(lombok.AccessLevel.NONE)
    private List<HolderKey> deferredHolderKeys = List.of();
    private final List<StoredCredential> issuedCredentials = new ArrayList<>();

    // A collected credential retains its own holder binding even after a new proof batch is generated.
    private record StoredCredential(String sdJwt, HolderKey holderKey) { }

    public WalletBatchEntry(Wallet wallet) {
        super(wallet);
    }

    /** The credential at {@code index} with the holder key it is bound to. */
    public HeldCredential heldCredential(final int index) {
        final var stored = issuedCredentials.get(index);
        if (stored.holderKey() == null) {
            throw new IllegalStateException("No supported holder key is stored for credential at index " + index);
        }
        return new HeldCredential(stored.sdJwt(), stored.holderKey());
    }

    /** Every credential this issuance produced, each with its holder key. */
    public List<HeldCredential> heldCredentials() {
        return java.util.stream.IntStream.range(0, issuedCredentials.size()).mapToObj(this::heldCredential).toList();
    }

    private HeldCredential presentationCredential(int index, RequestObject request) {
        final var credential = heldCredential(index);
        credential.algorithmMismatch(request).ifPresent(reason -> {
            throw new IllegalStateException(reason);
        });
        return credential;
    }

    /** The whole credential, every Disclosure included, followed by a Key Binding JWT (RFC 9901 §4.3). */
    public String createPresentationForSdJwtIndex(final int index, RequestObject requestObject) {
        return presentationCredential(index, requestObject).present(requestObject.getClientId(), requestObject.getNonce());
    }

    /** Only the Disclosures the DCQL query of {@code requestObject} needs, followed by a Key Binding JWT. */
    public String createSelectiveDisclosurePresentationForSdJwtIndex(
            final int index,
            final RequestObject requestObject
    ) {
        return presentationCredential(index, requestObject).present(
                requestObject.getClientId(), requestObject.getNonce(), extractRequestedClaims(requestObject));
    }

    private List<DcqlClaimDto> extractRequestedClaims(RequestObject requestObject) {
        final var dcqlQuery = wallet.resolveVerificationQuery(requestObject);
        if (dcqlQuery.getCredentials() == null || dcqlQuery.getCredentials().isEmpty()) {
            return List.of();
        }

        List<DcqlClaimDto> claims = dcqlQuery.getCredentials().getFirst().getClaims();
        return claims == null ? List.of() : claims;
    }
    public void generateHolderKeys() {
        final var batch = getIssuerMetadata().getBatchCredentialIssuance();
        generateHolderKeys(batch == null || batch.getBatchSize() == null ? 1 : batch.getBatchSize());
    }

    // Each holder needs an independent key and a builder bound to that key.
    @SuppressWarnings("PMD.AvoidInstantiatingObjectsInLoops")
    public void generateHolderKeys(int count) {
        proofs.clear();
        holderKeyPairs.clear();
        holderPublicKeys.clear();

        for (int i = 0; i < count; i++) {
            var pair = ECCryptoSupport.generateECKeyPair();
            var ec = new ECKey.Builder(Curve.P_256, (java.security.interfaces.ECPublicKey) pair.getPublic())
                    .keyUse(KeyUse.SIGNATURE)
                    .keyID("holder-key-" + UUID.randomUUID())
                    .build();
            holderKeyPairs.add(pair);
            holderPublicKeys.add(ec);
        }
    }

    // Each credential needs its own proof carrying its holder key.
    @SuppressWarnings("PMD.AvoidInstantiatingObjectsInLoops")
    public void createProofs() {
        if (getCredentialOffer() == null) {
            throw new IllegalStateException("Offer or token missing for proof generation");
        }

        proofs.clear();

        for (ECKey pub : holderPublicKeys) {
            final JwtProof proof = new JwtProof(
                    getIssuerMetadata().getCredentialIssuer(),
                    getCNonce(),
                    pub,
                    holderKeyPairs.get(holderPublicKeys.indexOf(pub)),
                    wallet.getMockAttestationAuthority()
            );
            proofs.add(proof);
        }
    }

    // The nonce is shared, but every proof must retain its own holder key.
    @SuppressWarnings("PMD.AvoidInstantiatingObjectsInLoops")
    public void createProofs(final String uniqueNonce) {
        if (getCredentialOffer() == null) {
            throw new IllegalStateException("Offer or token missing for proof generation");
        }
        proofs.clear();
        for (ECKey pub : holderPublicKeys) {
            var proof = new JwtProof(
                    getIssuerMetadata().getCredentialIssuer(),
                    uniqueNonce,
                    pub,
                    holderKeyPairs.get(holderPublicKeys.indexOf(pub)),
                    wallet.getMockAttestationAuthority()
            );
            proofs.add(proof);
        }
    }

    public List<String> getProofsAsJwt() {
        return proofs.stream().map(JwtProof::toJwt).toList();
    }

    /** Capture the exact compact proofs included in the request before any encryption. */
    List<String> serializeRequestProofs() {
        final var serialized = getProofsAsJwt();
        if (!serialized.isEmpty()) {
            WalletSigningAlgorithms.checkProofs(selectedConfiguration(), serialized);
        }
        lastRequestProofs = serialized;
        return lastRequestProofs;
    }

    /** Read-only view; deliberate replacement of a proof batch uses {@link #setProofsFromJwt(List)}. */
    public List<JwtProof> getProofs() {
        return Collections.unmodifiableList(proofs);
    }

    public void setProofsFromJwt(final List<JwtProof> proofs) {
        this.proofs.clear();
        for (JwtProof p : proofs) {
            this.proofs.add(p);
        }
    }

    /** Puts {@code credential} in place of the one at {@code index}, to present something other than what was issued. */
    public void replaceIssuedCredential(final int index, final String credential) {
        final var original = issuedCredentials.get(index);
        issuedCredentials.set(index, new StoredCredential(credential, original.holderKey()));
    }

    public void clearIssuedCredentials() {
        issuedCredentials.clear();
    }

    /**
     * Stores the actual credential and associates the key identified by its confirmation claim,
     * rather than assuming that credentials arrive in proof order.
     * Unknown or deliberately supplied artifacts remain available as raw credentials.
     */
    public void addIssuedCredential(String jwt) {
        issuedCredentials.add(credentialWithBinding(jwt, currentHolderKeys()));
    }

    void storeReceivedCredential(String jwt) {
        storeReceivedCredentials(List.of(jwt), false);
    }

    /** OID4VCI §§8.3 and 9.2 bind a deferred response to the keys proven in the initial request. */
    void beginDeferredIssuance(UUID transactionId) {
        setTransactionId(transactionId);
        deferredHolderKeys = proofs.stream().map(JwtProof::holderKey).toList();
    }

    /** Verify the entire response before appending credentials or replacing a deferred batch. */
    void storeReceivedCredentials(List<String> credentials, boolean deferred) {
        final var keys = deferred ? deferredHolderKeys : currentHolderKeys();
        final var verified = credentials.stream().map(jwt -> verifyReceivedCredential(jwt, keys)).toList();
        if (deferred) {
            issuedCredentials.clear();
        }
        issuedCredentials.addAll(verified);
    }

    private StoredCredential verifyReceivedCredential(String jwt, List<HolderKey> keys) {
        final var compact = jwt.split("~", 2)[0];
        final var signer = wallet.issuerSigner(compact, wallet.getTrustedCredentialSigner());
        final var signed = signer.verifySignature(compact, "dc+sd-jwt", "swiss-profile-vc:1.0.0");
        final var configuration = selectedConfiguration();
        WalletSigningAlgorithms.checkCredential(configuration, signed.getHeader().getAlgorithm());
        if (!configuration.has("vct")
                || !configuration.get("vct").asString().equals(signed.getPayload().toJSONObject().get("vct"))) {
            throw new IllegalStateException("Received credential does not match the selected VCT");
        }
        final var stored = credentialWithBinding(jwt, keys);
        if (stored.holderKey() == null) {
            throw new IllegalStateException("Received credential does not match a holder key from the Credential Request");
        }
        return stored;
    }

    private List<HolderKey> currentHolderKeys() {
        if (!proofs.isEmpty()) {
            return proofs.stream().map(JwtProof::holderKey).toList();
        }
        // Locally supplied credentials can be added without a Credential Request.
        return java.util.stream.IntStream.range(0, holderPublicKeys.size())
                .<HolderKey>mapToObj(i -> new HolderKey.P256(holderKeyPairs.get(i), holderPublicKeys.get(i)))
                .toList();
    }

    private StoredCredential credentialWithBinding(String jwt, List<HolderKey> keys) {
        final var boundKey = readHolderPublicKey(jwt);
        if (boundKey == null || boundKey.isPrivate()) {
            return new StoredCredential(jwt, null);
        }
        // Match key material independently of kid and proof order.
        final var required = boundKey.getRequiredParams();
        final var matching = keys.stream()
                .filter(key -> key.publicKey().getRequiredParams().equals(required))
                .findFirst()
                .orElse(null);
        return new StoredCredential(jwt, matching);
    }

    private JWK readHolderPublicKey(String sdJwt) {
        try {
            final var claims = SignedJWT.parse(sdJwt.split("~", 2)[0]).getJWTClaimsSet();
            final var confirmation = claims.getJSONObjectClaim("cnf");
            if (confirmation != null && confirmation.containsKey("jwk")) {
                return JWK.parse(JSONObjectUtils.getJSONObject(confirmation, "jwk"));
            }
        } catch (ParseException | IllegalArgumentException e) {
            log.debug("Credential does not contain a supported holder public key");
        }
        return null;
    }

    public String getVerifiableCredential(final int index) {
        if (issuedCredentials.size() <= index) {
            throw new IndexOutOfBoundsException("index out of bounds for verifiable credential " + index);
        }

        return issuedCredentials.get(index).sdJwt();
    }

    public List<String> getIssuedCredentials() {
        return issuedCredentials.stream().map(StoredCredential::sdJwt).toList();
    }
    
    public WalletBatchEntry duplicate() {
        WalletBatchEntry copy = new WalletBatchEntry(this.getWallet());

        copy.setIssuerVCDeepLink(this.getIssuerVCDeepLink());
        copy.setCredentialOffer(this.getCredentialOffer());
        copy.setIssuerWellKnownConfiguration(this.getIssuerWellKnownConfiguration());
        copy.setIssuerMetadata(this.getIssuerMetadata());
        copy.setIssuerMetadataRaw(this.getIssuerMetadataRaw());
        copy.setIssuerWellKnownConfigurationRaw(this.getIssuerWellKnownConfigurationRaw());
        copy.setToken(this.getToken());
        copy.setCNonce(this.getCNonce());
        copy.setIssuerSdJwt(this.getIssuerSdJwt());
        copy.setTransactionId(this.getTransactionId());
        copy.deferredHolderKeys = deferredHolderKeys;

        return copy;
    }

    public void setHolderPublicKeys(final List<ECKey> initialHolderPublicKeys) {
        this.holderPublicKeys.clear();
        for (final ECKey pub : initialHolderPublicKeys) {
            this.holderPublicKeys.add(pub);
        }
    }

    public void setHolderKeyPairs(final List<KeyPair> initialHolderKeyPairs) {
        this.holderKeyPairs.clear();
        for (final KeyPair pair : initialHolderKeyPairs) {
            this.holderKeyPairs.add(pair);
        }
    }

}
