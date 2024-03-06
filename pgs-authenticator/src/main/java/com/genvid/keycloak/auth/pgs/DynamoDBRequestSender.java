package com.genvid.keycloak.auth.pgs;

import software.amazon.awssdk.services.dynamodb.DynamoDbClient;

import java.time.Duration;
import java.time.Instant;
import java.util.Random;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.jboss.logging.Logger;

import software.amazon.awssdk.enhanced.dynamodb.Key;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbEnhancedClient;
import software.amazon.awssdk.enhanced.dynamodb.DynamoDbTable;
import software.amazon.awssdk.enhanced.dynamodb.TableSchema;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbAttribute;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbBean;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbPartitionKey;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbSortKey;
import software.amazon.awssdk.enhanced.dynamodb.model.DeleteItemEnhancedRequest;
import software.amazon.awssdk.enhanced.dynamodb.model.GetItemEnhancedRequest;
import software.amazon.awssdk.enhanced.dynamodb.model.PutItemEnhancedRequest;
import software.amazon.awssdk.services.dynamodb.model.DynamoDbException;

public class DynamoDBRequestSender {
  private static DynamoDbEnhancedClient dynamoDbClientEnhanced;
  private static DynamoDbClient dynamoDbClient;
  private static DynamoDbTable<PlayerItem> playersTable;
  private String playerDBName = "keycloak_pgs_players";
  private String fakePlayerID = "FAKE_PLAYER_ID";
  private static final Logger LOG = Logger.getLogger(DynamoDBRequestSender.class);
  private long intervalSeconds = 0;
  private String callerName;

  public DynamoDBRequestSender(String callerName, long intervalSeconds) {
    this.callerName = callerName;
    this.intervalSeconds = intervalSeconds;
  }

  public void start() {
    try {
      LOG.infof("Starting dynamoDbClient for %s", callerName);
      if (dynamoDbClient == null) {
        synchronized (DynamoDBRequestSender.class) {
          if (dynamoDbClient == null) {
            dynamoDbClient = DynamoDbClient.builder().region(software.amazon.awssdk.regions.Region.US_WEST_2).build();
            dynamoDbClientEnhanced = DynamoDbEnhancedClient.builder().dynamoDbClient(dynamoDbClient).build();

            TableSchema<PlayerItem> tableSchema = TableSchema.fromBean(PlayerItem.class);
            playersTable = dynamoDbClientEnhanced.table(playerDBName, tableSchema);
            // Added to avoid spike on 1st call after deployment.
            getUserIdByPlayerID(fakePlayerID);
          }
        }
      }

      if (intervalSeconds > 0) {
        ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor();
        AtomicReference<String> userIdWrapper = new AtomicReference<>();

        Runnable getUserOperation = () -> {
          userIdWrapper.set(getUserIdByPlayerID(fakePlayerID));
        };

        executor.scheduleAtFixedRate(() -> {
          logOperationWithDuration(getUserOperation, "getFakeUserFromDynamoDB");
        }, 0, generateRandomDelay(), TimeUnit.SECONDS);
      }
    } catch (Exception e) {
      LOG.errorf("Failed to start dynamodb for %, error ", callerName, e.getMessage());
    }
  }

  private long generateRandomDelay() {
    Random random = new Random();

    return (long) (intervalSeconds * (0.5 + random.nextDouble()));
  }

  public String getUserIdByPlayerID(String playerID) {
    try {
      PlayerItem keyItem = new PlayerItem();

      keyItem.setPlayerID(playerID);
      keyItem.setGamePlayerID(playerID);

      GetItemEnhancedRequest request = GetItemEnhancedRequest.builder()
          .consistentRead(false)
          .key(item -> item.partitionValue(playerID).sortValue(playerID)).build();

      PlayerItem itemEnhanced = playersTable.getItem(request);

      if (itemEnhanced != null) {
        return itemEnhanced.userID;
      }
    } catch (DynamoDbException amazonException) {
      LOG.errorf("Issue with DynamoDB during PGS authentication. %s", amazonException.getMessage());
    }
    return null;
  }

  public String addPlayerToTable(String playerID, String userID) {
    try {
      PlayerItem newItem = new PlayerItem();

      newItem.setPlayerID(playerID);
      newItem.setGamePlayerID(playerID);
      LOG.infof("Adding userID to table %s", userID);
      newItem.setUserID(userID);

      PutItemEnhancedRequest<PlayerItem> putRequest = PutItemEnhancedRequest.builder(
          PlayerItem.class)
          .item(newItem)
          .build();
      playersTable.putItem(putRequest);

    } catch (DynamoDbException amazonException) {
      LOG.errorf("Issue with DynamoDB during addition in %s. %s", callerName, amazonException.getMessage());
    }
    return null;
  }

  public boolean removePlayerFromTable(String playerID) {
    try {
      Key key = Key.builder().partitionValue(playerID).sortValue(playerID).build();

      DeleteItemEnhancedRequest deleteRequest = DeleteItemEnhancedRequest.builder()
          .key(key)
          .build();

      playersTable.deleteItem(deleteRequest);

    } catch (DynamoDbException amazonException) {
      LOG.errorf("Issue with DynamoDB during deletion in %s. %s", callerName, amazonException.getMessage());
      return false;
    }
    return true;
  }

  public void logOperationWithDuration(Runnable operation, String operationName) {
    Instant start = Instant.now();

    operation.run();

    Instant end = Instant.now();
    Duration duration = Duration.between(start, end);

    if (duration.toMillis() > 800) {
      LOG.infof("%s Operation Long '%s' took %d milliseconds", callerName, operationName, duration.toMillis());
    } else if (duration.toMillis() < 50) {
      LOG.infof("%s Operation Short '%s' took %d milliseconds", callerName, operationName, duration.toMillis());
    } else {
      LOG.infof("%s Operation Medium '%s' took %d milliseconds", callerName, operationName, duration.toMillis());
    }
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
}
