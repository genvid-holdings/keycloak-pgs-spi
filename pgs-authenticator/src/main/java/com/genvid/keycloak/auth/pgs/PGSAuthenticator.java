package com.genvid.keycloak.auth.pgs;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.DatastoreProvider;

import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Table;
import com.amazonaws.services.dynamodbv2.model.AmazonDynamoDBException;
import com.amazonaws.services.dynamodbv2.document.Item;

import com.google.api.client.auth.oauth2.BearerToken;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.googleapis.auth.oauth2.GoogleAuthorizationCodeTokenRequest;
import com.google.api.client.googleapis.auth.oauth2.GoogleTokenResponse;
import com.google.api.client.http.HttpExecuteInterceptor;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.JsonFactory;
import com.google.api.client.json.gson.GsonFactory;
import com.google.api.services.games.Games;
import com.google.api.services.games.model.ApplicationVerifyResponse;
import com.google.common.base.Optional;
import com.google.api.client.http.HttpRequest;

public class PGSAuthenticator implements Authenticator {

  private DynamoDB dynamoDB;
  private String googleTokenEndpoint = "https://oauth2.googleapis.com/token";
  private String playerDBName = "keycloak_pgs_players";

  Map<String, String> envVarPrefixMap = new HashMap<String, String>() {
    {
      put("demoapp-public", "TNR");
      put("murkwood-public", "SHA");
    }
  };

  // Static HTTP transport factory used by the API to communicate with the
  // Game Services API.
  private static NetHttpTransport httpTransport = new NetHttpTransport();

  private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

  public PGSAuthenticator(KeycloakSession session, DynamoDB dynamoDB) {
    this.dynamoDB = dynamoDB;
  }

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    LOG.info("authenticator PGS called");
    MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();
    String playerID = queryParams.getFirst("pgs_player_id");
    String authcode = queryParams.getFirst("pgs_auth_code");
    String trySilent = queryParams.getFirst("try_silent_auth");
    LOG.infof("playerID [%s], authcode [%s]", playerID, authcode);
    try {
      if (trySilent == null) {
        context.attempted();
        return;
      }
      if (playerID == null || playerID == "") {
        context.failure(AuthenticationFlowError.UNKNOWN_USER);
        return;
      }

      // Check authentication Code
      Player player = new Player();
      player.setPlayerId(playerID);
      AtomicReference<Optional<AuthenticationFlowError>> authErrorWrapper = new AtomicReference<>();

      Runnable exchangeOperation = () -> {
        authErrorWrapper.set(exchangeAuthCode(authcode, player, context));
      };

      logOperationWithDuration(exchangeOperation, "exchangeAuthCode");
      if (authErrorWrapper.get().isPresent()) {
        LOG.error("Code exchange did not succeed. Aborting PGS login.");
        context.attempted();
        return;
      }
      KeycloakSession session = context.getSession();

      RealmModel realm = context.getRealm();
      AtomicReference<String> userIdWrapper = new AtomicReference<>();

      Runnable getUserOperation = () -> {
        try {
          userIdWrapper.set(this.getUserIdByPlayerID(playerID));
        } catch (AmazonDynamoDBException amazonException) {
          LOG.errorf("Issue with DynamoDB during PGS authentication. %s", amazonException.getMessage());
        }
      };
      logOperationWithDuration(getUserOperation, "getUserFromDynamoDB");

      String userId = userIdWrapper.get();
      if (userId == null || userId == "") {
        LOG.infof("PlayerID is not linked %s", playerID);
        context.failure(AuthenticationFlowError.UNKNOWN_USER);
        return;
      }

      DatastoreProvider p = ((DatastoreProvider) session.getProvider(DatastoreProvider.class));
      AtomicReference<UserModel> existingUserWrapper = new AtomicReference<>();

      Runnable getUserbyIdOperation = () -> {
        try {
          existingUserWrapper.set(p.users().getUserById(realm, userId));
        } catch (Exception e) {
          LOG.errorf("Exception while getting a user from keycloak %s", e.getMessage());
          context.failure(AuthenticationFlowError.UNKNOWN_USER);
        }
      };
      logOperationWithDuration(getUserbyIdOperation, "getUserbyIdFromKeycloak");
      UserModel existingUser = existingUserWrapper.get();
      if (existingUser == null) {
        LOG.warnf("Keycloak and DynamoDB diverged! User %s is unknown for playerid %s", userId, playerID);
        context.failure(AuthenticationFlowError.UNKNOWN_USER);
        return;
      }

      context.setUser(existingUser);
      LOG.infof("Successful login with PGS userID [%s], PlayerID [%s] ", userId, playerID);
      context.success();
      return;
    } catch (Exception e) {
      LOG.errorf("Unexpected issue during PGS authentication", e.getMessage());
      e.printStackTrace();
      return;
    }
  }

  public static void logOperationWithDuration(Runnable operation, String operationName) {
    Instant start = Instant.now();

    operation.run();

    Instant end = Instant.now();
    Duration duration = Duration.between(start, end);

    LOG.infof("Operation '%s' took %d milliseconds", operationName, duration.toMillis());
  }

  private String getUserIdByPlayerID(String playerID) {
    Table table = dynamoDB.getTable(playerDBName);

    Item item = table.getItem("playerID", playerID, "gamePlayerID", playerID);
    if (item == null) {
      return "";
    } else {
      return item.getString("userID");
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

  /**
   * Exchanges the authcode for an access token credential. The credential
   * is the associated with the given player.
   *
   * @param authCode - the non-null authcode passed from the client.
   * @param player   - the player object which the given authcode is
   *                 associated with.
   * @return the AuthenticationFlowError indicating the outcome of the exchange.
   */
  private Optional<AuthenticationFlowError> exchangeAuthCode(String authCode, Player player,
      AuthenticationFlowContext context) {
    try {
      KeycloakSession session = context.getSession();
      ClientModel client = session.getContext().getClient();
      String clientIDKeycloak = client.getClientId();

      if (authCode == null) {
        LOG.errorf("empty authcode received for playerid %s", player.getPlayerId());
        return Optional.of(AuthenticationFlowError.INVALID_CREDENTIALS);
      }

      if (envVarPrefixMap.get(clientIDKeycloak) == null) {
        LOG.errorf("ClientID %s is not part of map of supported clients", clientIDKeycloak);
        return Optional.of(AuthenticationFlowError.CREDENTIAL_SETUP_REQUIRED);
      }
      String kcClientPrefix = envVarPrefixMap.get(clientIDKeycloak);

      String clientSecretEnvVarName = "PGS_GOOGLE_SECRET_" + kcClientPrefix;
      String clientIDEnvVarName = "PGS_GOOGLE_CLIENTID_" + kcClientPrefix;
      String applicationIdEnvVarName = "PGS_GOOGLE_APPLICATIONID_" + kcClientPrefix;

      String clientSecret = System.getenv(clientSecretEnvVarName);
      String clientID = System.getenv(clientIDEnvVarName);
      String applicationId = System.getenv(applicationIdEnvVarName);
      // If the envs var aren't set, we can't access any APIs, so return
      // an error.
      if (clientSecret == null || clientID == null || applicationId == null) {
        if (clientSecret == null) {
          LOG.error(clientSecretEnvVarName + " env var is not set properly");
        }
        if (clientID == null) {
          LOG.error(clientIDEnvVarName + " env var is not set properly");
        }
        if (applicationId == null) {
          LOG.error(applicationIdEnvVarName + " env var is not set properly");
        }
        return Optional.of(AuthenticationFlowError.CREDENTIAL_SETUP_REQUIRED);
      }

      GoogleTokenResponse tokenResponse = new GoogleAuthorizationCodeTokenRequest(
          httpTransport,
          GsonFactory.getDefaultInstance(),
          googleTokenEndpoint,
          clientID,
          clientSecret,
          authCode,
          "")
          .execute();

      Credential credential = new Credential.Builder(BearerToken.authorizationHeaderAccessMethod())
          .setJsonFactory(com.google.api.client.json.gson.GsonFactory.getDefaultInstance())
          .setTransport(httpTransport)
          .setTokenServerEncodedUrl(googleTokenEndpoint)
          .setClientAuthentication(new HttpExecuteInterceptor() {
            @Override
            public void intercept(HttpRequest request) throws IOException {
            }
          })
          .build()
          .setFromTokenResponse(tokenResponse);

      player.setCredential(credential);
      if (!tokenResponse.isEmpty()) {
        LOG.info("token response not empty %s" + player.getPlayerId());
      } else {
        LOG.errorf("token response is empty %s" + player.getPlayerId());
      }

      boolean ok = verifyPlayer(player, applicationId,
          httpTransport, GsonFactory.getDefaultInstance());
      if (ok) {
        LOG.infof("Google authcode exchange success: Player_id %s" + player.getPlayerId());
      } else {
        LOG.errorf("Google authcode exchange failure: Player_id %s" + player.getPlayerId());
      }
      return ok ? Optional.absent() : Optional.of(AuthenticationFlowError.ACCESS_DENIED);

    } catch (IOException e) {
      LOG.error(e.getMessage());
    }

    return Optional.of(AuthenticationFlowError.INTERNAL_ERROR);
  }

  /**
   * Checks that the access token has access to the Games API, and that
   * the player id used by the client matches the playerId associated
   * with the accessToken.
   *
   * @param player
   * @param applicationId
   * @param transport
   * @param jsonFactory
   * @return
   * @throws IOException
   */
  private boolean verifyPlayer(Player player, String applicationId, NetHttpTransport transport,
      JsonFactory jsonFactory) throws IOException {
    Games gamesAPI = new Games(transport, jsonFactory, player.getCredential());

    ApplicationVerifyResponse resp = gamesAPI.applications().verify(applicationId).execute();

    LOG.infof("PlayerID from AuthCode %s", resp.getPlayerId());
    if (player.getPlayerId().equals(resp.getPlayerId())) {
      return true;
    }
    LOG.errorf("PlayerID from AuthCode %s does not match playerID from FE request [%s] vs [%s]", player.getPlayerId(),
        resp.getPlayerId());

    return false;
  }
}
