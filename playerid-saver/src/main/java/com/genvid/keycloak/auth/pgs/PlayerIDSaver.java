package com.genvid.keycloak.auth.pgs;

import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

public class PlayerIDSaver implements Authenticator {

    // Static HTTP transport factory used by the API to communicate with the
    // Game Services API.

    private static final Logger LOG = Logger.getLogger(PlayerIDSaver.class);

    public PlayerIDSaver(KeycloakSession session) {
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        LOG.info("authenticator PlayerIDSaver called");
        MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();
        String playerID = queryParams.getFirst("pgs_player_id");
        String authcode = queryParams.getFirst("pgs_auth_code");
        LOG.infof("playerID [%s], authcode [%s]", playerID, authcode);
        if (playerID == null || playerID == "") {
            System.out.println("PLAYERID is null during PGS login");
            context.attempted();
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.setClientNote("playerID", playerID);
        context.attempted();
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
}
