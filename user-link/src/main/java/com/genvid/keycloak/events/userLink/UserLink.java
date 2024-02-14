
package com.genvid.keycloak.events.userLink;

import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.amazonaws.services.dynamodbv2.AmazonDynamoDB;
import com.amazonaws.services.dynamodbv2.AmazonDynamoDBClientBuilder;
import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Item;
import com.amazonaws.services.dynamodbv2.document.Table;
import com.amazonaws.services.dynamodbv2.document.spec.DeleteItemSpec;

public class UserLink implements EventListenerProvider {
    private static AmazonDynamoDB client;
    private static DynamoDB dynamoDB;

    private final KeycloakSession session;

    private static final Logger LOG = Logger.getLogger(UserLink.class);
    private String playerDBName = "keycloak_pgs_players";
    private String playerIDField = "playerID";
    private String gamePlayerIDField = "gamePlayerID";
    private String userIDField = "userID";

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
        RealmModel realm = this.session.getContext().getRealm();
        String sessionID = event.getSessionId();

        if (event.getType() == EventType.LOGIN) {
            handleLoginEvent(event, realm, sessionID);
            return;
        }

        if (event.getType() == EventType.LOGOUT) {
            handleLogoutEvent(realm, sessionID);
            return;
        }
    }

    private void handleLogoutEvent(RealmModel realm, String sessionID) {
        if (sessionID == null) {
            LOG.warn("sessionID is null inside LOGOUT event");
            return;
        }
        UserSessionModel userSession = this.session.sessions().getUserSession(realm, sessionID);
        String playerID = userSession.getNote(playerIDField);
        System.out.println("onEvent EventType.LOGOUT");
        if (playerID != null) {
            LOG.info("Logout: Player ID detected, unlinking player...");
            unlinkPlayerFromUser(playerID);
        }
    }

    private void handleLoginEvent(Event event, RealmModel realm, String sessionID) {
        String userID = event.getUserId();
        AuthenticationSessionModel authSession = this.session.getContext().getAuthenticationSession();
        String playerID = authSession.getClientNote(playerIDField);
        if (playerID != null) {
            LOG.info("Login: Player ID detected, linking player...");
            linkPlayerToUser(playerID, userID);
            if (sessionID == null) {
                LOG.warn("sessionID is null inside LOGIN event");
                return;
            }

            UserSessionModel userSession = this.session.sessions().getUserSession(realm, sessionID);
            userSession.setNote(playerIDField, playerID);
        }
    }

    private void linkPlayerToUser(String playerID, String userID) {
        Table table = dynamoDB.getTable(playerDBName);
        try {
            Item item = table.getItem(playerIDField, playerID, gamePlayerIDField, playerID);
            if (item == null) {
                Item newItem = new Item().withPrimaryKey(
                        playerIDField, playerID,
                        gamePlayerIDField, playerID)
                        .withString(userIDField, userID);

                table.putItem(newItem);

                LOG.infof("Successfully linked playerID [%s] to user [%s]", playerID, userID);
            } else {
                LOG.info("Player already linked, skipping.");
            }

        } catch (Exception e) {
            LOG.error("Create items failed.");
            LOG.error(e.getMessage());
        }
    }

    private void unlinkPlayerFromUser(String playerID) {
        Table table = dynamoDB.getTable(playerDBName);
        try {
            Item item = table.getItem(playerIDField, playerID, "gamePlayerID", playerID);
            if (item == null) {
                LOG.infof("PlayerID [%s] not linked, skipping...", playerID);
                return;
            }

            DeleteItemSpec deleteItemSpec = new DeleteItemSpec().withPrimaryKey(
                    playerIDField, playerID,
                    gamePlayerIDField,
                    playerID);
            table.deleteItem(deleteItemSpec);

            LOG.infof("Unlinked playerID [%s]", playerID);

        } catch (Exception e) {
            LOG.errorf("Error unlinking player [%s]", playerID);
            LOG.error(e.getMessage());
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
