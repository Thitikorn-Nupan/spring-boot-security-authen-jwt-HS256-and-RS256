package com.ttknp.authenjwths256andrs256.controllers;

import com.ttknp.authenjwths256andrs256.entities.register.LoginRequest;
import com.ttknp.authenjwths256andrs256.entities.register.LoginResponse;
import com.ttknp.authenjwths256andrs256.helpers.jwt.JwtSpringSecurityContextHelper;
import com.ttknp.authenjwths256andrs256.services.H2LoginService;
import io.jsonwebtoken.Claims;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.Date;

@RestController
@RequestMapping(value = "/h2")
public class H2LoginControl {

    private final H2LoginService h2LoginService;

    @Autowired
    public H2LoginControl(H2LoginService h2LoginService) {
        this.h2LoginService = h2LoginService;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@RequestBody LoginRequest loginRequest) {
        // return ResponseEntity.ok(h2LoginService.loginJWTHS256(loginRequest));
        return ResponseEntity.ok(h2LoginService.loginJWTRS256(loginRequest));
    }

    @GetMapping("/claim")
    public ResponseEntity<Claims> claim() {
        return ResponseEntity.ok(JwtSpringSecurityContextHelper.getClaim());
    }
    /*{
        "exp": 1768103990,
        "user": {
            "password": null,
            "createBy": "Admin",
            "role": "admin",
            "email": "alex@outlook.co.th",
            "username": "alex ryder"
        },
        "iat": 1768100390
    }*/

    @GetMapping("/principal")
    public ResponseEntity<Object> principal() {
        return ResponseEntity.ok(JwtSpringSecurityContextHelper.getPrincipal());
    }
    /*{
        "createBy": "Admin",
        "createDatetime": null,
        "modifyDatetime": null,
        "username": "alex ryder",
        "password": null,
        "email": "alex@outlook.co.th",
        "role": "admin"
    }*/

    @GetMapping("/expirationDate")
    public ResponseEntity<Date> expirationDate() {
        return ResponseEntity.ok(JwtSpringSecurityContextHelper.getExpirationDate());
    }

    @GetMapping("/issueDate")
    public ResponseEntity<Date> issueDate() {
        return ResponseEntity.ok(JwtSpringSecurityContextHelper.getIssueDate());
    }
}
