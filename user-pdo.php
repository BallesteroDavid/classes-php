<?php 
// Classe Userpdo pour gérer des users avec PDO
class UserPdo {
    // Attribut privés
    private $id;
    private $password;      //  Password hashé
    private $connected = false;     //  Booleen -> user connecté ou non

    // Attribut publics
    public $login;
    public $email;
    public $firstname;
    public $lastname;

    // Connexion PDO
    private $pdo;

    // Construct -> connexion PDO
    public function __construct($pdo){
        $this->pdo = $pdo;
    }

    // Methode register (nouveau user)
    public function register($login, $password, $email, $firstname, $lastname) {
        // Hashage du mot de passe
        $passwordHash = password_hash($password, PASSWORD_DEFAULT);

        // Préparation de la request SQL avec PDO
        $stmt = $this->pdo->prepare(
            "INSERT INTO utilisateurs (login, password, email, firstname, lastname)
            VALUES (:login, :password, :email, :firstname, :lastname)"
        );

        // Exécution avec les paramètres
        $stmt->execute([
            ':login' => $login,
            ':password' => $passwordHash,
            ':email' => $email,
            ':firstname' => $firstname,
            ':lastname' => $lastname
        ]);

        // Mise à jour des attributs de l'objet
        $this->id = $this->pdo->lastInsertId();
        $this->login = $login;
        $this->password = $passwordHash;
        $this->email = $email;
        $this->firstname = $firstname;
        $this->lastname = $lastname;
        $this->connected = true;

        // Retourne toutes les infos du user
        return $this->getAllInfos();
    }

    // Methode connect (connect le user)
    public function connect($login, $password) {
        // Préparation de la request pour récupérer le user par login
        $stmt = $this->pdo->prepare(
            "SELECT * FROM utilisateurs WHERE login = :login"
        );
        $stmt->execute([
            ':login' => $login
        ]);

        // Récupération du résultat
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        // Vérification du password
        if ($row && password_verify($password, $row['password'])) {
            $this->id = $row['id'];
            $this->login = $row['login'];
            $this->password = $row['password'];
            $this->email = $row['email'];
            $this->firstname = $row['firstname'];
            $this->lastname = $row['lastname'];
            $this->connected = true;
            // Connexion réussie
            return true; 
        }
        // Connexion échouée
        return false;
    }

    // Methode disconnect (deconnecte le user)
    public function disconnect() {
        $this->id = null;
        $this->login = null;
        $this->password = null;
        $this->email = null;
        $this->firstname = null;
        $this->lastname = null;
        $this->connected = false;
    }

    // Methode delete  (supprime le user et le déco)
    public function delete() {
        if ($this->connected && $this->id) {
            $stmt = $this->pdo->prepare(
                "DELETE FROM utilisateurs WHERE id = :id"
            );
            $stmt->execute([
                ':id' => $this->id
            ]);

            // Déconnexion après suppression
            $this->disconnect();
            return true;
        }
        return false;
    }

    // Méthode update (user update)
    public function update($login, $password, $email, $firstname, $lastname) {
        if ($this->connected && $this->id) {
            // Hashage du nouveau mot de passe
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);

            $stmt = $this->pdo->prepare(
                "UPDATE utilisateurs
                SET login = :login,
                    password = :password,
                    email = :email,
                    firstname = :firstname,
                    lastname = :lastname
                WHERE id = :id"
            );

            $stmt->execute([
                ':login' => $login,
                ':password' => $passwordHash,
                ':email' => $email,
                ':firstname' => $firstname,
                ':lastname' => $lastname,
                ':id' => $this->id
            ]);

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

    // Methode isConnected (renvoie true si user connecté)
    public function isConnected(){
        return $this->connected;
    }

    // Methode getAllInfos (return toutes les infos du user)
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
    public function getLogin() {return $this->login;}
    public function getEmail() {return $this->email;}
    public function getFirstname() {return $this->firstname;}
    public function getLastname() {return $this->lastname;}
}