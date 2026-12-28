package ch.admin.bj.swiyu.swiyu_test_wallet.wallet.credential;

import ch.admin.bj.swiyu.swiyu_test_wallet.wallet.artefact.KeyBindingJwt;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;

import java.security.KeyPair;

/** The wallet's signing key for both the issuance proof and the subsequent Key Binding JWT. */
public sealed interface HolderKey {
    JWK publicKey();

    KeyBindingJwt.Builder sign(KeyBindingJwt.Builder binding);

    record P256(KeyPair pair, ECKey publicKey) implements HolderKey {
        @Override
        public KeyBindingJwt.Builder sign(KeyBindingJwt.Builder binding) {
            return binding.signedWith(pair);
        }
    }

    record Ed25519(OctetKeyPair pair) implements HolderKey {
        public Ed25519 {
            if (!Curve.Ed25519.equals(pair.getCurve()) || !pair.isPrivate()) {
                throw new IllegalArgumentException("An Ed25519 signing key is required");
            }
        }

        @Override
        public OctetKeyPair publicKey() {
            return pair.toPublicJWK();
        }

        @Override
        public KeyBindingJwt.Builder sign(KeyBindingJwt.Builder binding) {
            return binding.signedWithEd25519(pair);
        }

        @Override
        public String toString() {
            return publicKey().toString();
        }
    }
}
