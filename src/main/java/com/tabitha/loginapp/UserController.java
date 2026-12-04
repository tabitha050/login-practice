package com.tabitha.loginapp;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import jakarta.servlet.http.HttpSession;

@Controller
public class UserController {

    private final UserRepository repo;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    public UserController(UserRepository repo) {
        this.repo = repo;
    }

    @GetMapping("/")
    public String signin() {
        return "signin";
    }

    @GetMapping("/signup")
    public String signup() {
        return "signup";
    }

    @PostMapping("/signup")
    public String register(@RequestParam String username,
                           @RequestParam String firstName,
                           @RequestParam String password,
                           @RequestParam String confirmPassword,
                           Model model) {

        if (!password.equals(confirmPassword) || repo.existsByUsername(username)) {
            model.addAttribute("error", "Check passwords or username!");
            return "signup";
        }

        User user = new User();
        user.setUsername(username);
        user.setFirstName(firstName);
        user.setPassword(encoder.encode(password));

        repo.save(user);

        return "redirect:/";
    }

    @PostMapping("/signin")
    public String login(@RequestParam String username,
                        @RequestParam String password,
                        HttpSession session,
                        Model model) {

        User user = repo.findByUsername(username).orElse(null);

        if (user != null && encoder.matches(password, user.getPassword())) {
            session.setAttribute("firstName", user.getFirstName());
            return "redirect:/home";
        }

        model.addAttribute("error", "Invalid username or password!");
        return "signin";
    }

    @GetMapping("/home")
    public String home(HttpSession session, Model model) {

        if (session.getAttribute("firstName") == null) {
            return "redirect:/";
        }

        model.addAttribute("firstName", session.getAttribute("firstName"));
        return "home";
    }

    @GetMapping("/logout")
    public String logout(HttpSession session) {
        session.invalidate();
        return "redirect:/";
    }
}