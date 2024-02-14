
package com.genvid.keycloak.events.userLink;

import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.storage.DatastoreProvider;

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
      linkPlayerToUser(playerID, userID, realm);
      if (sessionID == null) {
        LOG.warn("sessionID is null inside LOGIN event");
        return;
      }

      UserSessionModel userSession = this.session.sessions().getUserSession(realm, sessionID);
      userSession.setNote(playerIDField, playerID);
    }
  }

  private void linkPlayerToUser(String playerID, String userID, RealmModel realm) {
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
        addPgsLinkedUserAttribute(realm, userID);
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

  private void addPgsLinkedUserAttribute(RealmModel realmID, String userID) {
    DatastoreProvider p = ((DatastoreProvider) this.session.getProvider(DatastoreProvider.class));
    UserModel user = p.users().getUserById(realmID, userID);
    String pgsLinkedProperty = "\"pgsLinked2\": {\"localizationKey\": \"teneriffe-pgs-linked-message\"}";

    try {
      String attr = getUserActionsAttribute(user);
      if (attr != null) {
        LOG.info("userActions attribute already exists. " + attr);
        // Add pgsLinked property to existing object if doesn't exist
        if (attr.indexOf("pgsLinked2") != -1) {
          LOG.info("pgsLinked2 property already exists in userActions attribute.");
          return;
        } else {
          LOG.info("pgsLinked2 property missing from userActions attribute.");
          String existingAttr = attr.substring(1, attr.length() - 1);
          String newUserAction = "{" + pgsLinkedProperty + "," + existingAttr + "}";
          user.setSingleAttribute("userActions", newUserAction);
          LOG.info("newUserAction: " + newUserAction);
        }
      } else {
        String pgsAction = "{" + pgsLinkedProperty + "}";
        user.setSingleAttribute("userActions", pgsAction);
        LOG.info("Attribute added. pgsAction: " + pgsAction);
      }
    } catch (Exception e) {
      LOG.error("Attribute addition failed.");
      LOG.error(e.getMessage());
    }
  }

  private String getUserActionsAttribute(UserModel user) {
    String attr = user.getFirstAttribute("userActions");
    try {
      LOG.info("Attribute value. " + attr);
    } catch (Exception e) {
      LOG.error("getUserActionsAttribute Failed.");
      LOG.error(e.getMessage());
    }
    return attr;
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
