package ch.admin.bj.swiyu.swiyu_test_wallet.wallet;

import ch.admin.bj.swiyu.gen.verifier.model.RequestObject;
import tools.jackson.databind.JsonNode;

/**
 * A signed Request Object whose verifier identity, signature and Swiss request parameters have been checked.
 * The original DCQL JSON preserves properties not yet represented by the generated API models.
 */
public record VerifiedVerificationRequest(RequestObject request, JsonNode dcqlQuery) { }
