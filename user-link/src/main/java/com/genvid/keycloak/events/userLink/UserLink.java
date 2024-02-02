
package com.genvid.keycloak.events.userLink;

import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.amazonaws.services.dynamodbv2.AmazonDynamoDB;
import com.amazonaws.services.dynamodbv2.AmazonDynamoDBClientBuilder;
import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Item;
import com.amazonaws.services.dynamodbv2.document.Table;

public class UserLink implements EventListenerProvider {
    static AmazonDynamoDB client;
    static DynamoDB dynamoDB;

    private final KeycloakSession session;

    public UserLink(KeycloakSession session) {
        this.session = session;
        if (client == null) {
            AmazonDynamoDBClientBuilder builder = AmazonDynamoDBClientBuilder.standard();
            builder.setRegion("us-west-2");
            client = builder.build();
            dynamoDB = new DynamoDB(client);
        }

    }

    @Override
    public void onEvent(Event event) {
        if (event.getType() == EventType.LOGIN) {
            String userID = event.getUserId();
            AuthenticationSessionModel authSession = this.session.getContext().getAuthenticationSession();
            String playerID = authSession.getClientNote("playerID");
            if (playerID != null) {
                System.out.println("Player ID detected, linking player...");;
                linkPlayerToUser(playerID, userID);
            }
        }
    }

    private void linkPlayerToUser(String playerID, String userID) {
        Table table = dynamoDB.getTable("kc_pgs_players");
        try {
            Item item = table.getItem("playerID", playerID, "gamePlayerID", playerID);
            if (item == null) {
                Item newItem = new Item().withPrimaryKey("playerID", playerID, "gamePlayerID", playerID)
                    .withString("userID", userID);

                table.putItem(newItem);

                System.out.println("Successfully linked playerID " + playerID + " to user " + userID);
            } else {
                System.out.println("Player already linked, skipping.");
            }

        } catch (Exception e) {
            System.err.println("Create items failed.");
            System.err.println(e.getMessage());        
        }
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        // NOOP
    }

    @Override
    public void close() {
        // NOOP
    }
}
