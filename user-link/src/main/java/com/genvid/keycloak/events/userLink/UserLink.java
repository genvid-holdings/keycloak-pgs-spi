
package com.genvid.keycloak.events.userLink;

import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.storage.DatastoreProvider;

import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbAttribute;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbBean;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbPartitionKey;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbSortKey;

import com.genvid.keycloak.auth.pgs.DynamoDBRequestSender;

public class UserLink implements EventListenerProvider {
  private DynamoDBRequestSender requestSender;

  private final KeycloakSession session;

  private static final Logger LOG = Logger.getLogger(UserLink.class);
  private String playerIDField = "playerID";

  public UserLink(KeycloakSession session, DynamoDBRequestSender requestSender) {
    this.session = session;
    this.requestSender = requestSender;
  }

  @DynamoDbBean
  public static class PlayerItem {
    private String playerID;
    private String gamePlayerID;
    private String userID;

    @DynamoDbPartitionKey
    public String getPlayerID() {
      return playerID;
    }

    public void setPlayerID(String playerID) {
      this.playerID = playerID;
    }

    @DynamoDbSortKey
    public String getGamePlayerID() {
      return gamePlayerID;
    }

    public void setGamePlayerID(String gamePlayerID) {
      this.gamePlayerID = gamePlayerID;
    }

    @DynamoDbAttribute("userID")
    public String getUserID() {
      return userID;
    }

    public void setUserID(String userID) {
      this.userID = userID;
    }
  }

  @Override
  public void onEvent(Event event) {
    RealmModel realm = this.session.getContext().getRealm();
    if (event.getType() == EventType.LOGIN) {
      handleLoginEvent(event, realm);
      return;
    }
  }

  private void handleLoginEvent(Event event, RealmModel realm) {
    String userID = event.getUserId();
    AuthenticationSessionModel authSession = this.session.getContext().getAuthenticationSession();
    String playerID = authSession.getClientNote(playerIDField);
    if (playerID != null) {
      linkPlayerToUser(playerID, userID, realm);
    }
  }

  private void linkPlayerToUser(String playerID, String userID, RealmModel realm) {
    try {
      String userIDFromDB = requestSender.getUserIdByPlayerID(playerID, true);

      if (userIDFromDB == null || !userID.equals(userIDFromDB)) {
        requestSender.addPlayerToTable(playerID, userID);
        LOG.infof("Successfully linked playerID [%s] to user [%s]", playerID, userID);
        addPgsLinkedUserAttribute(realm, userID);
      }
    } catch (Exception e) {
      LOG.errorf("Failed to link playerID [%s] to user [%s]. Error: [%s]", playerID, userID, e.getMessage());
    }
  }

  private void addPgsLinkedUserAttribute(RealmModel realmID, String userID) {
    DatastoreProvider p = ((DatastoreProvider) this.session.getProvider(DatastoreProvider.class));
    UserModel user = p.users().getUserById(realmID, userID);
    String pgsAction = "{\"pgsLinked\": {\"localizationKey\": \"teneriffe-pgs-linked-message\"}}";

    try {
      String actionsAttr = user.getFirstAttribute("userActions");
      if (actionsAttr != null) {
        LOG.infof("userActions attribute already exists. [%s]", actionsAttr);

        if (actionsAttr.indexOf("pgsLinked") != -1) {
          LOG.info("pgsLinked property already exists in userActions attribute.");
          return;
        }
        String existingActions = actionsAttr.substring(1, actionsAttr.length() - 1);
        String pgsLinkedProperty = pgsAction.substring(1, pgsAction.length() - 1);
        String newUserAction = "{" + pgsLinkedProperty + "," + existingActions + "}";
        user.setSingleAttribute("userActions", newUserAction);
        LOG.debugf("Updated userActions: [%s]", newUserAction);
      } else {
        user.setSingleAttribute("userActions", pgsAction);
        LOG.debugf("Attribute added. pgsAction: [%s]", pgsAction);
      }
    } catch (Exception e) {
      LOG.errorf("Attribute addition failed. Error: [%s]", e.getMessage());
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
