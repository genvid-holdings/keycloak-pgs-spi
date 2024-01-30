package com.genvid.keycloak.auth.device;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.QueryParam;
import javax.ws.rs.HeaderParam;
import java.util.HashMap;
import java.util.Map;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.StringJoiner;
import java.util.Optional;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.lang.InterruptedException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;

/**
 * {@code
 * curl -v http://localhost:8081/auth/realms/demo/simple-resource/ping | jq -C .
 * }
 */
public class DeviceProxyResource {

  private static final Logger LOG = Logger.getLogger(DeviceProxyResource.class);

  public DeviceProxyResource(KeycloakSession session) {
  }

  public static class AuthDeviceResponse {
    public String redirect_uri;
  }

  @GET
  @Path("device")
  @Produces(MediaType.APPLICATION_JSON)
  public Response device(
      @HeaderParam("Origin") String request_origin,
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

    System.out.println("PGS In ping");

    Map<String, String> requestBodyParams = new HashMap<>();

    if (pgs_player_id != null) {
      requestBodyParams.put("pgs_player_id", pgs_player_id);
      LOG.debug("playerID supplied, will try silent login");
    }
    if (client_id != null) {
      requestBodyParams.put("client_id", client_id);
    }
    if (code_challenge != null) {
      requestBodyParams.put("code_challenge", code_challenge);
    }
    if (code_challenge_method != null) {
      requestBodyParams.put("code_challenge_method", code_challenge_method);
    }
    if (state != null) {
      requestBodyParams.put("state", state);
    }
    if (response_mode != null) {
      requestBodyParams.put("response_mode", response_mode);
    }

    // TODO put the correct base URL for keycloak...
    requestBodyParams.put("redirect_uri", "http://localhost:8080/realms/MILE/auth-custom/callback");
    requestBodyParams.put("fail_request_if_pgs_fails", "1");

    requestBodyParams.put("response_type", response_type);
    System.out.println("response_type" + response_type);

    System.out.println("after response_mode");
    requestBodyParams.put("scope", "openid");
    if (nonce != null) {
      requestBodyParams.put("nonce", nonce);
    }
    if (pgs_player_id != null) {
      try {
        HttpResponse<String> responseFromPGS = this.sendPGSLoginRequest(requestBodyParams);
        if (responseFromPGS != null) {
          Response response = sendPGSLoginResponseOnSuccess(responseFromPGS, request_origin);
          if (response != null) {
            // if we successfully sent a request to PGS and were able to process the
            // response
            // then send the response to the caller
            // Otherwise, continue with the device flow with UI
            return response;
          }
        }
      } catch (Exception e) {
        e.printStackTrace();
      }
    }
    return null;
  }

  private Response sendPGSLoginResponseOnSuccess(HttpResponse<String> response, String request_origin)
      throws JsonProcessingException {
    if (response.statusCode() != 302) {
      // Cannot proceed if PGS authenticator did not respond with success
      return null;
    }
    Optional<String> location = response.headers().firstValue("Location");
    if (!location.isPresent()) {
      return null;
    }

    AuthDeviceResponse resp = new AuthDeviceResponse();
    resp.redirect_uri = location.get();
    System.out.println("Origin " + request_origin);
    // resp.redirect_uri = URLEncoder.encode(location, StandardCharsets.UTF_8);
    ObjectMapper objectMapper = new ObjectMapper();
    String json = objectMapper.writeValueAsString(resp);
    System.out.println("json: " + json);
    return Response.status(200)
        .entity(json)
        .header("Content-Type", "application/json")
        .header("Access-Control-Allow-Origin", request_origin)
        .build();
  }

  private HttpResponse<String> sendPGSLoginRequest(Map<String, String> requestBodyParams)
      throws IOException, InterruptedException {
    String requestBody = buildRequestBody(requestBodyParams);
    String endpoint = "http://localhost:8080/realms/MILE/protocol/openid-connect/auth";

    endpoint = appendQueryParameters(endpoint, requestBodyParams);
    HttpClient httpClient = HttpClient.newHttpClient();

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(endpoint))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
        .build();

    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      return response;
    } finally {
      httpClient = null;
    }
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
}
