package com.ttknp.authenjwths256andrs256.entities.register;

import java.sql.Timestamp;

public record LoginModel(String createBy, Timestamp createDatetime, Timestamp modifyDatetime, String username, String password, String email, String role) {
    @Override
    public String toString() {
        final StringBuffer sb = new StringBuffer("LoginModel{");
        sb.append("createBy='").append(createBy).append('\'');
        sb.append(", createDatetime=").append(createDatetime);
        sb.append(", modifyDatetime=").append(modifyDatetime);
        sb.append(", username='").append(username).append('\'');
        sb.append(", password='").append(password).append('\'');
        sb.append(", email='").append(email).append('\'');
        sb.append(", role='").append(role).append('\'');
        sb.append('}');
        return sb.toString();
    }
}
