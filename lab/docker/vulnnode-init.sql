USE vuln_node_app_db;
CREATE TABLE IF NOT EXISTS users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  fullname VARCHAR(255),
  username VARCHAR(255),
  password VARCHAR(255),
  email VARCHAR(255),
  phone VARCHAR(255),
  profilepic VARCHAR(255)
);
INSERT INTO users (fullname, username, password, email, phone)
VALUES ('Anubis Local Fixture', 'labuser', 'labpass', 'fixture@example.invalid', '000000000');
