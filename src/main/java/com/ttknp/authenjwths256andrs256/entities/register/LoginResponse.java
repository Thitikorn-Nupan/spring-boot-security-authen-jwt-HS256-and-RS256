package com.ttknp.authenjwths256andrs256.entities.register;

public record LoginResponse(String id, String idToken, String accessToken) {
    @Override
    public String toString() {
        final StringBuffer sb = new StringBuffer("LoginResponse{");
        sb.append("id='").append(id).append('\'');
        sb.append(", idToken='").append(idToken).append('\'');
        sb.append(", accessToken='").append(accessToken).append('\'');
        sb.append('}');
        return sb.toString();
    }
}