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
import org.keycloak.sessions.AuthenticationSessionModel;

import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.*;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.http.SdkHttpClient;

public class PGSAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

    public PGSAuthenticator(KeycloakSession session) {
        System.out.println("PGSAuthenticator");
        LOG.info("PGSAuthenticator");

    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();

        String playerID = queryParams.getFirst("player_id");
        String auth = queryParams.getFirst("authcode");
        // LOG.warnf("player id from info", playerID);
        System.out.println("player id from info1");
        KeycloakSession session = context.getSession();

        // Check authention Code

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
        System.out.println("getUserIdByPlayerID called");

        DynamoDbClient dynamoDbClient = DynamoDbClient.builder()
                .region(software.amazon.awssdk.regions.Region.US_WEST_2)
                .credentialsProvider(DefaultCredentialsProvider.create())
                .build();
        try {
            dynamoDbClient.describeTable(DescribeTableRequest.builder().tableName("kc_pgs_players").build());
        } catch (ResourceNotFoundException e) {
            System.out.println("Table kc_pgs_players does not exist");
            System.out.println(e.getMessage());
            return ""; // Table does not exist
        }
        System.out.println("table described");
        String userID = this.getItem(dynamoDbClient);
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

    private String getItem(DynamoDbClient dynamoDbClient) {
        Map<String, AttributeValue> key = new HashMap<>();

        key.put("playerID", AttributeValue.builder().s("1").build());
        key.put("gamePlayerID", AttributeValue.builder().s("2").build());

        GetItemRequest getItemRequest = GetItemRequest.builder()
                .tableName("kc_pgs_players")
                .key(key)
                .build();

        GetItemResponse getItemResponse = dynamoDbClient.getItem(getItemRequest);
        Map<String, AttributeValue> item = getItemResponse.item();
        if (item != null && !item.isEmpty()) {
            // Item found, process the attributes
            for (Map.Entry<String, AttributeValue> entry : item.entrySet()) {
                System.out.println(entry.getKey() + ": " + entry.getValue());
                return entry.getValue().s();
            }
        } else {
            System.out.println("Item not found");
        }
        return getItemResponse.item().toString();
    }
}
