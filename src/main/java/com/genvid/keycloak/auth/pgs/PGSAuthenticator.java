package com.genvid.keycloak.auth.pgs;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import javax.swing.plaf.synth.Region;
import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import software.amazon.awssdk.services.dynamodb.model.DynamoDbException;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.GetItemRequest;

public class PGSAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

    public PGSAuthenticator(KeycloakSession session) {
        System.out.println("PGSAuthenticator");
        LOG.info("PGSAuthenticator");

    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        MultivaluedMap<String, String> queryParams1 = context.getUriInfo().getQueryParameters();

        String playerID = queryParams1.getFirst("player_id");
        // LOG.warnf("player id from info", playerID);
        System.out.println("player id from info1");
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        String userId = this.getUserIdByPlayerID(playerID);
        UserModel existingUser = session.users().getUserById(realm, userId);
        if (existingUser == null) {
            System.out.println("User not found");
        } else {
            System.out.println("User found");
        }

        // TODO Get userid from TNR service
        context.setUser(existingUser);

        // TODO Handle error cases (id not found, or user not authenticated)
        context.success();
    }

    private String getUserIdByPlayerID(String playerID) {
        DynamoDbClient ddb = DynamoDbClient.builder()
                .region(software.amazon.awssdk.regions.Region.US_WEST_2)
                .build();
        return "0fb8ce79-3785-4693-9152-915122e6881c";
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
