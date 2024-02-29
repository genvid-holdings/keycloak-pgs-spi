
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

import com.amazonaws.services.dynamodbv2.AmazonDynamoDB;
import com.amazonaws.services.dynamodbv2.AmazonDynamoDBClientBuilder;
import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Item;
import com.amazonaws.services.dynamodbv2.document.Table;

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
    Table table = dynamoDB.getTable(playerDBName);
    try {
      Item item = table.getItem(playerIDField, playerID, gamePlayerIDField, playerID);
      if (item == null || !item.getString(userIDField).equals(userID)) {
        Item newItem = new Item().withPrimaryKey(
            playerIDField, playerID,
            gamePlayerIDField, playerID)
            .withString(userIDField, userID);

        table.putItem(newItem);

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
