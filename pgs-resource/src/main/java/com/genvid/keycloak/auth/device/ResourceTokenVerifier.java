package com.genvid.keycloak.auth.device;

import org.keycloak.common.VerificationException;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.AsymmetricSignatureVerifierContext;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.ServerECDSASignatureVerifierContext;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.TokenVerifier;

public class ResourceTokenVerifier {
  private PublicKeyGetter publicKeyGetter;

  public ResourceTokenVerifier(String baseUri) {
    publicKeyGetter = new PublicKeyGetter(baseUri);
  }

  public boolean inspectAccessTokenAndCheckUser(String mile, String tokenString, String userId) {
    JsonWebToken parsedToken = verifyToken(mile, tokenString, userId);
    if (parsedToken != null) {
      System.out.println("userid from token " + parsedToken.getSubject());
      System.out.println("userid from request" + userId);
      return parsedToken.getSubject().equals(userId);
    }
    return false;
  }

  public JsonWebToken verifyToken(String realm, String token, String userId) {
    try {
      TokenVerifier<JsonWebToken> verifier = TokenVerifier.create(token, JsonWebToken.class);
      String kid = verifier.getHeader().getKeyId();
      String algorithm = verifier.getHeader().getAlgorithm().name();
      KeyWrapper key = publicKeyGetter.getRealmPublicKey(realm, algorithm, kid);
      System.out.println("Found key " + key);
      AsymmetricSignatureVerifierContext verifierContext = new AsymmetricSignatureVerifierContext(key);
      JsonWebToken parsedToken = verifier.verifierContext(verifierContext).verify().getToken();
      System.out.println("verify returned ");
      return parsedToken;
    } catch (VerificationException e) {
      throw new RuntimeException("Failed to decode token", e);
    }
  }
}
