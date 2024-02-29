package com.genvid.keycloak.auth.token;

import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.AsymmetricSignatureVerifierContext;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.ServerECDSASignatureVerifierContext;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.crypto.Algorithm;

import org.keycloak.TokenVerifier;

public class TokenAuthenticator implements Authenticator {

    // Static HTTP transport factory used by the API to communicate with the
    // Game Services API.

    private static final Logger LOG = Logger.getLogger(TokenAuthenticator.class);
    private KeycloakSession session;
    private PublicKeyGetter publicKeyGetter;

    public TokenAuthenticator(KeycloakSession session) {
        this.session = session;
        publicKeyGetter = new PublicKeyGetter(session.getContext());
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();
        String accessToken = queryParams.getFirst("access_token");
        String playerID = queryParams.getFirst("pgs_player_id");

        if (accessToken == null) {
            context.attempted();
            return;
        }

        UserModel user = authenticateWithAccessToken(context, accessToken);
        if (user != null) {
            context.setUser(user);
            LOG.infof("Token authentication succeeded for user", user.getId());
            context.success();
        } else {
            LOG.errorf("Token authentication failed for playerID [%s].", playerID);
            context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
        }
        return;
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void action(AuthenticationFlowContext context) {
    }

    @Override
    public void close() {
    }

    private UserModel authenticateWithAccessToken(AuthenticationFlowContext context, String tokenString) {
        String userId = this.inspectAccessTokenAndRetrieveUser(context, tokenString);
        if (userId != null) {
            return session.users().getUserById(context.getRealm(), userId);
        }
        return null;
    }

    private String inspectAccessTokenAndRetrieveUser(AuthenticationFlowContext context, String tokenString) {
        RealmModel realm = context.getRealm();

        JsonWebToken parsedToken = verifyToken(realm.getName(), tokenString, JsonWebToken.class);

        if (parsedToken != null) {
            return parsedToken.getSubject();
        }
        return null;
    }

    public <T extends JsonWebToken> T verifyToken(String realm, String token, Class<T> clazz) {
        try {
            TokenVerifier<T> verifier = TokenVerifier.create(token, clazz);
            String kid = verifier.getHeader().getKeyId();
            String algorithm = verifier.getHeader().getAlgorithm().name();
            KeyWrapper key = publicKeyGetter.getRealmPublicKey(realm, algorithm, kid);
            AsymmetricSignatureVerifierContext verifierContext;
            switch (algorithm) {
                case Algorithm.ES256:
                case Algorithm.ES384:
                case Algorithm.ES512:
                    verifierContext = new ServerECDSASignatureVerifierContext(key);
                    break;
                default:
                    verifierContext = new AsymmetricSignatureVerifierContext(key);
            }
            verifier.verifierContext(verifierContext);
            verifier.verify();
            return verifier.getToken();
        } catch (VerificationException e) {
            throw new RuntimeException("Failed to decode token", e);
        }
    }
}
