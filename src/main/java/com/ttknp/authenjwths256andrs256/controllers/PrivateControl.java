package com.ttknp.authenjwths256andrs256.controllers;

import com.ttknp.authenjwths256andrs256.entities.business.Actor;
import com.ttknp.authenjwths256andrs256.entities.business.Message;
import com.ttknp.authenjwths256andrs256.services.ActorService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.List;

@RestController
@RequestMapping(value = "/private")
public class PrivateControl {

    private final ActorService actorService;

    @Autowired
    public PrivateControl(ActorService actorService) {
        this.actorService = actorService;
    }

    @GetMapping("/content")
    public ResponseEntity<Message> content() {
        return ResponseEntity.ok(new Message("private content"));
    }

    @GetMapping("/actors")
    public ResponseEntity<List<Actor>> actors() {
        return ResponseEntity.ok(actorService.getActors());
    }

}