package com.genvid.keycloak.auth.pgs;

import java.util.HashMap;
import java.util.Map;

import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.*;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;

public class PGSAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

    public PGSAuthenticator(KeycloakSession session) {
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        System.out.println("authenticator PGS called");
        MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();
        System.out.println("map size" + queryParams.size());

        boolean reportFailureOnAuthenticationFailure = queryParams.getFirst("fail_request_if_pgs_fails") != null;

        String playerID = queryParams.getFirst("pgs_player_id");
        if (playerID == null || playerID == "") {
            System.out.println("PlayerID param not present");
            if (reportFailureOnAuthenticationFailure)
                context.failure(AuthenticationFlowError.USER_CONFLICT);
            else
                context.attempted();
            return;
        }

        LOG.infof("PlayerID from request %s", playerID);
        LOG.infof("authcode from request %s", playerID);
        KeycloakSession session = context.getSession();

        RealmModel realm = context.getRealm();
        String userId = this.getUserIdByPlayerID(playerID);
        if (userId == "") {
            LOG.infof("PlayerID is not linked %s", playerID);
            if (reportFailureOnAuthenticationFailure)
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            else
                context.attempted();
            return;

        }
        UserModel existingUser = session.users().getUserById(realm, userId);
        if (existingUser == null) {
            LOG.warnf("Keycloak and DynamoDB diverged! User %s is unknown for playerid %s", userId, playerID);
            if (reportFailureOnAuthenticationFailure)
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            else
                context.attempted();
            return;
        }
        System.out.println("PGS authenticator success!");
        context.setUser(existingUser);
        LOG.infof("Successful login with PGS userID [%s], PlayerID [%s] ", userId, playerID);
        context.success();
    }

    private String getUserIdByPlayerID(String playerID) {
        DynamoDbClient dynamoDbClient = DynamoDbClient.builder()
                .region(software.amazon.awssdk.regions.Region.US_WEST_2)
                .credentialsProvider(DefaultCredentialsProvider.create())
                .build();
        try {
            dynamoDbClient.describeTable(DescribeTableRequest.builder().tableName("kc_pgs_players").build());
            return this.getItem(dynamoDbClient, playerID);
        } catch (ResourceNotFoundException e) {
            LOG.errorf("Expected dynamodb resource does not exist in the current AWS environment %s", e.getMessage());
            return ""; // Table does not exist
        }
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

    private String getItem(DynamoDbClient dynamoDbClient, String playerID) {
        Map<String, AttributeValue> key = new HashMap<>();

        key.put("playerID", AttributeValue.builder().s(playerID).build());
        key.put("gamePlayerID", AttributeValue.builder().s(playerID).build());

        GetItemRequest getItemRequest = GetItemRequest.builder()
                .tableName("kc_pgs_players")
                .key(key)
                .build();

        GetItemResponse getItemResponse = dynamoDbClient.getItem(getItemRequest);
        Map<String, AttributeValue> item = getItemResponse.item();
        if (item != null && !item.isEmpty()) {
            return item.get("userID").s();
        }
        return "";
    }
}
