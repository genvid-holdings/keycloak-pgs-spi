package com.genvid.keycloak.auth.device;

import org.apache.james.mime4j.stream.Event;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authorization.util.Tokens;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.AuthenticationFlowBindings;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.AuthenticationFlowResolver;
import org.keycloak.protocol.AuthorizationEndpointBase;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.grants.device.DeviceGrantType;
import org.keycloak.protocol.oidc.grants.device.endpoints.DeviceEndpoint;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.TokenUtil;

import javax.ws.rs.ForbiddenException;
import javax.ws.rs.GET;
import javax.ws.rs.NotAuthorizedException;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.client.ClientBuilder;
import javax.ws.rs.client.WebTarget;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.QueryParam;
import java.util.HashMap;
import java.util.Map;
import java.util.List;
import java.net.URL;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.StringJoiner;
import java.util.Optional;
import java.net.URLEncoder;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * {@code
 * curl -v http://localhost:8081/auth/realms/demo/simple-resource/ping | jq -C .
 * }
 */
public class SimpleRealmResource extends AuthorizationEndpointBase {

  private final KeycloakSession session;
  private final AccessToken token;

  public SimpleRealmResource(KeycloakSession session, EventBuilder event) {
    super(session, event);
    this.session = session;
    this.token = Tokens.getAccessToken(session);
  }

  public static class AuthDeviceResponse {
    public String Code;
  }

  @GET
  @Path("device")
  @Produces(MediaType.APPLICATION_JSON)
  public Response device(
      @QueryParam("pgs_player_id") String pgs_player_id,
      @QueryParam("client_id") String client_id,
      @QueryParam("scope") String scope,
      @QueryParam("redirect_uri") String redirect_uri,
      @QueryParam("state") String state,
      @QueryParam("response_mode") String response_mode,
      @QueryParam("nonce") String nonce,
      @QueryParam("response_type") String response_type,
      @QueryParam("code_challenge") String code_challenge,
      @QueryParam("code_challenge_method") String code_challenge_method) {
    KeycloakContext context = session.getContext();
    RealmModel realm = context.getRealm();
    ClientModel clientModel = realm.getClientByClientId("demoapp-public");
    System.out.println("PGS In ping");
    EventBuilder event = new EventBuilder(realm, session, context.getConnection());

    HttpClient httpClient = HttpClient.newHttpClient();
    Map<String, String> requestBodyParams = new HashMap<>();
    if (pgs_player_id != null) {
      System.out.println("player not null" + pgs_player_id);
      requestBodyParams.put("pgs_player_id", pgs_player_id);
    } else {
      System.err.println("player is null");
    }
    if (client_id != null) {
      System.out.println("client_id not null" + client_id);
      requestBodyParams.put("client_id", client_id);
    }
    if (code_challenge != null) {
      System.out.println("code_challenge not null" + code_challenge);
      requestBodyParams.put("code_challenge", code_challenge);
    }
    if (code_challenge_method != null) {
      System.out.println("code_challenge_method not null" + code_challenge_method);
      requestBodyParams.put("code_challenge_method", code_challenge_method);
    }

    requestBodyParams.put("redirect_uri",
        "http://localhost:8080/realms/MILE/auth-custom/callback");
    // requestBodyParams.put("redirect_uri", redirect_uri);
    requestBodyParams.put("response_type", response_type);
    System.out.println("response_type" + response_type);
    if (state != null) {
      requestBodyParams.put("state", state);
      System.out.println("state" + state);
    }
    requestBodyParams.put("response_mode", response_mode);
    System.out.println("after response_mode");
    requestBodyParams.put("scope", "openid");
    if (nonce != null) {
      requestBodyParams.put("nonce", nonce);
    }

    System.out.println("before buildRequestBody");
    String requestBody = buildRequestBody(requestBodyParams);
    System.out.println("after buildRequestBody");
    String endpoint = "http://localhost:8080/realms/MILE/protocol/openid-connect/auth";

    System.out.println("before appendQueryParameters");
    endpoint = appendQueryParameters(endpoint, requestBodyParams);
    System.out.println("after appendQueryParameters");

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(endpoint))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
        .build();

    // Send the request and handle the response
    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      System.out.println("StatusCode" + response.statusCode());
      if (response.statusCode() == 302) {
        // Successful response
        Optional<String> newLocation = response.headers().firstValue("Location");
        String code = "";
        if (newLocation.isPresent()) {
          System.out.println("newLocation: " + newLocation.get());
          code = getCodeFromUrl(newLocation.get());
        } else {
          System.out.println("newLocation: empty");
        }

        System.out.println("Code: " + code);
        AuthDeviceResponse resp = new AuthDeviceResponse();
        resp.Code = code;
        ObjectMapper objectMapper = new ObjectMapper();
        String json = objectMapper.writeValueAsString(resp);
        System.out.println("json: " + json);
        return Response.status(200)
            .entity(json)
            .header("Content-Type", "application/json") // Set appropriate headers
            .build();
      } else {
        System.err.println("Error: " + response.statusCode() + ", " + response.body());
        return Response.serverError().build();
      }
    } catch (Exception e) {
      e.printStackTrace();
    } finally {
      httpClient = null;
    }
    return null;
  }

  @GET
  @Path("callback")
  @Produces(MediaType.APPLICATION_JSON)
  public Response callback(@QueryParam("code") String code) {
    System.err.println("Callback!!!: " + code);

    return Response.ok("callback").build();
  }

  private static String appendQueryParameters(String url, Map<String, String> params) {
    StringJoiner sj = new StringJoiner("&");
    for (Map.Entry<String, String> entry : params.entrySet()) {
      sj.add(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
          + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
    }
    return url + "?" + sj.toString();
  }

  private static String buildRequestBody(Map<String, String> params) {
    StringJoiner sj = new StringJoiner("&");
    for (Map.Entry<String, String> entry : params.entrySet()) {
      sj.add(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
          + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
    }
    return sj.toString();
  }

  public String getCodeFromUrl(String urlString) {
    try {
      URL url = new URL(urlString);
      String query = url.getQuery();
      System.out.println("query: " + query);

      if (query != null && !query.isEmpty()) {
        String[] pairs = query.split("&");

        for (String pair : pairs) {
          System.out.println("pair: " + pair);

          String[] keyValue = pair.split("=");
          String key = URLDecoder.decode(keyValue[0], "UTF-8");
          String value = URLDecoder.decode(keyValue[1], "UTF-8");
          System.out.println("key: " + key);
          System.out.println("value: " + value);
          if (key.equals("code")) {
            return value;
          }
        }
      }
    } catch (Exception e) {
      e.printStackTrace();
    }

    return "";
  }
}
