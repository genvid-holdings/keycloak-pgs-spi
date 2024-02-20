package com.genvid.keycloak.auth.device;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;

import com.amazonaws.services.dynamodbv2.AmazonDynamoDB;
import com.amazonaws.services.dynamodbv2.AmazonDynamoDBClientBuilder;
import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Item;
import com.amazonaws.services.dynamodbv2.document.Table;
import com.amazonaws.services.dynamodbv2.document.spec.DeleteItemSpec;

public class UserLinker {
  private static AmazonDynamoDB client;
  private static DynamoDB dynamoDB;

  private static final Logger LOG = Logger.getLogger(UserLinker.class);
  private String playerDBName = "keycloak_pgs_players";
  private String playerIDField = "playerID";
  private String gamePlayerIDField = "gamePlayerID";

  public UserLinker() {
    if (client == null) {
      AmazonDynamoDBClientBuilder builder = AmazonDynamoDBClientBuilder.standard();
      builder.setRegion("us-west-2");
      client = builder.build();
      dynamoDB = new DynamoDB(client);
    }
  }

  public boolean unlinkPlayerFromUser(String playerID, String userID) {
    Table table = dynamoDB.getTable(playerDBName);
    try {
      Item item = table.getItem(playerIDField, playerID, "gamePlayerID", playerID);
      if (item == null) {
        LOG.infof("PlayerID [%s] not linked, skipping...", playerID);
        return true;
      }

      DeleteItemSpec deleteItemSpec = new DeleteItemSpec().withPrimaryKey(
          playerIDField, playerID,
          gamePlayerIDField,
          playerID);
      table.deleteItem(deleteItemSpec);

      LOG.infof("Unlinked playerID [%s]", playerID);
      return true;

    } catch (Exception e) {
      LOG.errorf("Error unlinking player [%s]", playerID);
      LOG.error(e.getMessage());
      return false;
    }
  }
}
