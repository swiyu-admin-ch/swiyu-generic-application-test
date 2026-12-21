package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential;

import ch.admin.bj.swiyu.gen.verifier.model.DcqlClaimDto;
import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import ch.admin.bj.swiyu.swiyu_test_wallet.util.JwtSupport;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.WalletSigningAlgorithms;
import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.KeyBindingJwt;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;

import java.util.List;
import java.util.Optional;

/**
 * A Verifiable Credential the Wallet holds: the SD-JWT VC the Credential Issuer issued and the holder key it is bound to
 * ({@code cnf.jwk}, RFC 9901 §4.1.2). It knows how to present itself to a Verifier.
 *
 * @param sdJwt           {@code <Issuer-signed JWT>~<D1>~...~<DN>~}, as issued
 * @param holderKey the signing key matched to the public key in the credential's confirmation claim
 */
public record HeldCredential(String sdJwt, HolderKey holderKey) {

    /** OID4VP B.3.4 distinguishes the Issuer's SD-JWT from the holder's Key Binding JWT. */
    public Optional<String> algorithmMismatch(RequestObject request) {
        final var holderAlg = holderKey instanceof HolderKey.Ed25519 ? JWSAlgorithm.Ed25519 : JWSAlgorithm.ES256;
        final var issuerAlg = JwtSupport.parse(sdJwt.split("~", 2)[0]).getHeader().getAlgorithm();
        return WalletSigningAlgorithms.presentationMismatch(request, issuerAlg, holderAlg);
    }

    public JWK holderPublicKey() {
        return holderKey.publicKey();
    }

    /**
     * The whole credential, every Disclosure included, followed by a Key Binding JWT (RFC 9901 §4.3).
     *
     * @param audience the full Client Identifier of the Verifier (OID4VP Appendix B.3.6, §14.8)
     * @param nonce    the nonce of the Authorization Request
     */
    public String present(final String audience, final String nonce) {
        return present(sdJwt, audience, nonce);
    }

    private String present(final String selected, final String audience, final String nonce) {
        final var binding = KeyBindingJwt.forPresentation(selected, audience, nonce);
        return selected + holderKey.sign(binding).build();
    }

    /** Only the Disclosures needed for {@code requestedClaims} (see {@link DisclosureSelector}), then a Key Binding JWT. */
    public String present(final String audience, final String nonce, final List<DcqlClaimDto> requestedClaims) {
        try {
            final String selected = DisclosureSelector.select(sdJwt, requestedClaims);
            return present(selected, audience, nonce);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new IllegalStateException("Failed to create selective disclosure presentation", e);
        }
    }
}
