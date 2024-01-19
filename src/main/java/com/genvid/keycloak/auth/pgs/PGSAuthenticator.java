package com.genvid.keycloak.auth.pgs;

import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.forms.login.freemarker.model.IdentityProviderBean.IdentityProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class PGSAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

    public PGSAuthenticator(KeycloakSession session) {
        // configure from session
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        MultivaluedMap<String, String> queryParams1 = context.getUriInfo().getQueryParameters();

        String playerID = queryParams1.getFirst("player_id");
        System.out.println("player id from info" + playerID);

        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        UserModel existingUser = session.users().getUserById(realm, "84011ea8-0745-4d43-bffc-e037b3a75d27");
        // TODO Get userid from TNR service
        context.setUser(existingUser);

        // TODO Handle error cases (id not found, or user not authenticated)
        context.success();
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
        // NOOP
    }
}
