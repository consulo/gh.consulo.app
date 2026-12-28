package app.consulo.gh.service;

/**
 * The IDE-supplied parameters carried through GitHub inside the signed {@code state}.
 */
public record AuthRequest(String callbackUrl, String clientPublicKey) {
}
