<?php 

// Classe User pour gérer des Users
Class User {
    // Attribut privés
    private $id;
    private $password;  //  password hashé
    private $connected = false;     // En boolean pour savoir si user connecté

    // Attributs publics
    public $login;
    public $email;
    public $firstname;
    public $lastname;

    // Connexion mysqli
    private $connexion;   

    // Construct -> on passe la connexion mysql
    public function __construct($mysqli){
        $this->connexion = $mysqli;
    }

    // Methode register (nouveau user)
    public function register($login, $password, $email, $firstname, $lastname) {
        // Hashage du mdp pour la sécurité
        $passwordHash = password_hash($password, PASSWORD_DEFAULT);

        // Préparation de la request SQL pour un nouveau user
        $stmt = $this->connexion->prepare(
            "INSERT INTO utilisateurs (login, password, email, firstname, lastname) VALUES (?, ?, ?, ?, ?)"
        );
        $stmt->bind_param("sssss", $login, $passwordHash, $email, $firstname, $lastname);
        $stmt->execute();

        // Mise à jour des attributs de l'objet avec les infos du nouveau user
        $this->id = $this->connexion->insert_id;
        $this->login = $login;
        $this->password = $passwordHash;
        $this->email = $email;
        $this->firstname = $firstname;
        $this->lastname = $lastname;
        // User est automatiquement connecté
        $this->connected = true;

        // Renvoie les infos du user sous forme de tableau
        return $this->getAllInfos();
    }

    // Methode connect (connect le user)
    public function connect($login, $password) {
        // Préparation de la request pour récupérer le user selon le login
        $stmt = $this->connexion->prepare("SELECT * FROM utilisateurs WHERE login = ?");
        $stmt->bind_param("s", $login);
        $stmt->execute();
        $result = $stmt->get_result();

        // Vérifie si un user existe ce login
        if($row = $result->fetch_assoc()) {
            // Vérification si le password correspond
            if(password_verify($password, $row['password'])){
                // Mise à jour les attributs de l'objet avec les infos du user
                $this->id = $row['id'];
                $this->login = $row['login'];
                $this->password = $row['password'];
                $this->email = $row['email'];
                $this->firstname = $row['firstname'];
                $this->lastname = $row['lastname'];
                // User connecté
                $this->connected = true;

                // Connexion réussi
                return true;
            } 
        }
        // connexion échouée
        return false;
    }

    // Methode disconnect (déconnecte le user)
    public function disconnect() {
        $this->id = null;
        $this->login = null;
        $this->password = null;
        $this->email = null;
        $this->firstname = null;
        $this->lastname = null;
        $this->connected = false;
    }

    // Methode delete (supprime le user et le deco)
    public function delete() {
        if ($this->connected && $this->id) {
            $stmt = $this->connexion->prepare("DELETE FROM utilisateurs WHERE id = ?");
            $stmt->bind_param("i", $this->id);
            $stmt->execute();
            // Déconnecte après suppression
            $this->disconnect();
            return true;
        }
        // Echec si non connecté
        return false;
    }

    // Méthode update (user update)
    public function update($login, $password, $email, $firstname, $lastname) {
        if ($this->connected && $this->id) {
            // Hashage du nouveau mot de passe
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            $stmt = $this->connexion->prepare(
                "UPDATE utilisateurs SET login = ?, password = ?, email = ?, firstname = ?, lastname = ? WHERE id = ?"
            );
            $stmt->bind_param("sssssi", $login, $passwordHash, $email, $firstname, $lastname, $this->id);
            $stmt->execute();

            // Mise à jour des attributs de l'objet
            $this->login = $login;
            $this->password = $passwordHash;
            $this->email = $email;
            $this->firstname = $firstname;
            $this->lastname = $lastname;

            return true;
        }
        return false;
    }

    // Methode isConnected (return true si user connecté)
    public function isConnected(){
        return $this->connected;
    }

    // Methode getAllInfos (return un tableau avec toutes les infos du user)
    public function getAllInfos(){
        return [
            'id' => $this->id,
            'login' => $this->login,
            'email' => $this->email,
            'firstname' => $this->firstname,
            'lastname' => $this->lastname
        ];
    }

    // Getters pour récupérer chaque attribut
    public function getLogin() { return $this->login; }
    public function getEmail() { return $this->email; }
    public function getFirstname() { return $this->firstname; }
    public function getLastname() { return $this->lastname; }
}
