package com.ttknp.authenjwths256andrs256.entities.register;

public record LoginRequest(String username, String password) {
    @Override
    public String toString() {
        final StringBuffer sb = new StringBuffer("LoginRequest{");
        sb.append("username='").append(username).append('\'');
        sb.append('}');
        return sb.toString();
    }
}
