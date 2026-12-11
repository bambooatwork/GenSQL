-- Database and rows for the WAF lab. Import with:
--   mysql --socket=$LAB_ROOT/mysql.sock -u root < schema.sql
CREATE DATABASE IF NOT EXISTS bench;
USE bench;
DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id INT PRIMARY KEY,
  name VARCHAR(64),
  email VARCHAR(128)
);
INSERT INTO users VALUES
  (1, 'luther', 'luther@example.com'),
  (2, 'alice',  'alice@example.com'),
  (3, 'bob',    'bob@example.com');
DROP TABLE IF EXISTS orders;
CREATE TABLE orders (
  id INT PRIMARY KEY,
  user_id INT,
  total DECIMAL(10,2)
);
INSERT INTO orders VALUES (1, 1, 19.90), (2, 2, 5.00), (3, 1, 7.50);
