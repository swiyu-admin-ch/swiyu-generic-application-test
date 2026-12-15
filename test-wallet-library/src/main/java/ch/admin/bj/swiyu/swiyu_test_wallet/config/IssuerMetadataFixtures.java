package ch.admin.bj.swiyu.swiyu_test_wallet.config;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import lombok.experimental.UtilityClass;
import org.testcontainers.utility.MountableFile;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

@UtilityClass
public class IssuerMetadataFixtures {

    private static final String STANDARD_METADATA = "issuer/metadata.json";
    private static final String BOUND_CREDENTIAL_CONFIGURATION = "bound_example_sd_jwt";
    private static final String ED25519 = "Ed25519";

    /**
     * Builds isolated issuer metadata that advertises Ed25519 for OID4VCI Proof JWTs.
     *
     * <p>The standard metadata remains unchanged so older issuer images can still start for unrelated tests.</p>
     */
    // Unix permission bits deliberately use their conventional octal notation.
    @SuppressWarnings("PMD.AvoidUsingOctalValues")
    public static MountableFile cryptoAgilityMetadata() {
        try (InputStream metadata = IssuerMetadataFixtures.class
                .getResourceAsStream("/" + STANDARD_METADATA)) {
            if (metadata == null) {
                throw new IllegalStateException("Missing issuer metadata fixture: " + STANDARD_METADATA);
            }

            final JsonObject root;
            try (InputStreamReader reader = new InputStreamReader(metadata, StandardCharsets.UTF_8)) {
                root = JsonParser.parseReader(reader).getAsJsonObject();
            }
            final JsonArray supportedAlgorithms = root
                    .getAsJsonObject("credential_configurations_supported")
                    .getAsJsonObject(BOUND_CREDENTIAL_CONFIGURATION)
                    .getAsJsonObject("proof_types_supported")
                    .getAsJsonObject("jwt")
                    .getAsJsonArray("proof_signing_alg_values_supported");

            boolean ed25519Advertised = false;
            for (JsonElement algorithm : supportedAlgorithms) {
                if (ED25519.equals(algorithm.getAsString())) {
                    ed25519Advertised = true;
                    break;
                }
            }
            if (!ed25519Advertised) {
                supportedAlgorithms.add(ED25519);
            }

            final Path generatedMetadata = Files.createTempFile("issuer-crypto-agility-metadata-", ".json");
            Files.writeString(generatedMetadata, root.toString(), StandardCharsets.UTF_8);
            generatedMetadata.toFile().deleteOnExit();
            return MountableFile.forHostPath(generatedMetadata, 0444);
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to build crypto-agility issuer metadata", exception);
        }
    }

    /** Isolated metadata advertises the configured credential signing algorithm, without changing wallet proof algorithms. */
    public static MountableFile credentialSigningMetadata(final String algorithm) {
        return signingMetadata(false, algorithm);
    }

    /** Separate the signing keys of the Issuer from the algorithms accepted for Wallet proofs. */
    @SuppressWarnings("PMD.AvoidUsingOctalValues")
    public static MountableFile signingMetadata(final boolean bothHolderKeys, final String... algorithms) {
        try (InputStream metadata = IssuerMetadataFixtures.class.getResourceAsStream("/" + STANDARD_METADATA)) {
            if (metadata == null) {
                throw new IllegalStateException("Missing issuer metadata fixture: " + STANDARD_METADATA);
            }
            final JsonObject root;
            try (InputStreamReader reader = new InputStreamReader(metadata, StandardCharsets.UTF_8)) {
                root = JsonParser.parseReader(reader).getAsJsonObject();
            }
            final JsonArray signingAlgorithms = new JsonArray();
            for (final String algorithm : algorithms) {
                signingAlgorithms.add(algorithm);
            }
            final JsonArray proofAlgorithms = new JsonArray();
            proofAlgorithms.add("ES256");
            proofAlgorithms.add(ED25519);
            for (final var entry : root.getAsJsonObject("credential_configurations_supported").asMap().values()) {
                final var configuration = entry.getAsJsonObject();
                configuration.add("credential_signing_alg_values_supported", signingAlgorithms.deepCopy());
                if (bothHolderKeys) {
                    setProofAlgorithms(configuration, proofAlgorithms);
                }
            }
            final Path generatedMetadata = Files.createTempFile("issuer-credential-signing-metadata-", ".json");
            Files.writeString(generatedMetadata, root.toString(), StandardCharsets.UTF_8);
            generatedMetadata.toFile().deleteOnExit();
            return MountableFile.forHostPath(generatedMetadata, 0444);
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to build credential signing metadata", exception);
        }
    }

    private static void setProofAlgorithms(final JsonObject configuration, final JsonArray supported) {
        final var proofs = configuration.getAsJsonObject("proof_types_supported");
        if (proofs != null && proofs.has("jwt")) {
            proofs.getAsJsonObject("jwt").add("proof_signing_alg_values_supported", supported.deepCopy());
        }
    }

    /**
     * Isolated business-test metadata: two real credential types rather than two configuration IDs for one VCT.
     * The standard fixture is intentionally unchanged.
     */
    @SuppressWarnings("PMD.AvoidUsingOctalValues")
    public static MountableFile businessTypesMetadata() {
        try (InputStream metadata = IssuerMetadataFixtures.class.getResourceAsStream("/" + STANDARD_METADATA)) {
            if (metadata == null) {
                throw new IllegalStateException("Missing issuer metadata fixture: " + STANDARD_METADATA);
            }
            final JsonObject root;
            try (InputStreamReader reader = new InputStreamReader(metadata, StandardCharsets.UTF_8)) {
                root = JsonParser.parseReader(reader).getAsJsonObject();
            }
            root.getAsJsonObject("credential_configurations_supported")
                    .getAsJsonObject("bound_identity_profile_sd_jwt")
                    .addProperty("vct", "${external-url}/oid4vci/vct/business-identity-v01");
            final Path generatedMetadata = Files.createTempFile("issuer-business-types-metadata-", ".json");
            Files.writeString(generatedMetadata, root.toString(), StandardCharsets.UTF_8);
            generatedMetadata.toFile().deleteOnExit();
            return MountableFile.forHostPath(generatedMetadata, 0444);
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to build isolated business types metadata", exception);
        }
    }
}
