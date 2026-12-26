MATCH (n) DETACH DELETE n; //Clear existing data

//Create Services
CREATE
    (internet:Node {id: 'internet', name: 'Internet', type: 'external'}),
    (lb:Node {id: 'lb-01', name: 'Load Balancer', type: 'network', version: 'nginx/1.25.3', owner: 'platform', criticality: 'high'}),
    (api_gw:Node {id: 'api-gw', name: 'API GATEWAY', type: 'gateway', version: 'kong/3.6.1', image: 'kong:3.6.1', owner: 'platform', criticality: 'high'}),
    (auth:Node {id: 'auth-svc', name: 'Auth Service', type: 'service', version: '2.1.0', image: 'auth:2.1.0', language: 'python', owner: 'identity', criticality: 'high'}),
    (user:Node {id: 'user-svc', name: 'User Service', type: 'service', version: '1.8.2', image: 'user:1.8.2', language: 'java', owner: 'identity', criticality: 'high'}),
    (order:Node {id: 'order-svc', name: 'Order Service', type: 'service', version:'3.0.1', image:'order:3.0.1', language: 'go', owner: 'commerce', criticality: 'high'}),
    (payment:Node {id: 'payment-svc', name: 'Payment Service', type: 'service', version: '1.2.0', image: 'payment:1.2.0', language: 'java', owner: 'payments', criticality: 'high'}),
    (inventory:Node {id: 'inventory-svc', name: 'Inventory Service', type: 'service', version:'2.4.1', language: 'python', owner: 'commerce', criticality: 'medium'}),
    (notification:Node {id:'notify-svc', name: 'Notification Service', type: 'service', version: '1.0.3', language: 'node', owner: 'messaging', criticality: 'low'}),
    (report:Node {id: 'report-svc', name:'Reporting Service', type: 'service',version: '1.1.0', language: 'python', owner: 'data', criticality: 'low'}),
    (admin:Node {id: 'admin-svc', name:'Admin Service', type: 'service', version:'0.9.1', language: 'python', internal_only:true, owner: 'platform', criticality: 'medium'}),
    (kafka:Node {id: 'kafka-01', name: 'Kafka Broker', type: 'middleware', version: '3.7.0', owner: 'platform', criticality: 'high'}),
    (pg_main:Node {id: 'pg-main', name: 'Postgres Main', type: 'database', version: '16.2', owner: 'data', criticality: 'high'}),
    (pg_order:Node {id: 'pg-order', name: 'Postgres Orders', type: 'database', version: '16.2', owner: 'commerce', criticality: 'high'}),
    (redis_session:Node {id: 'redis-session', name: 'Redis Session', type: 'cache', version: '7.2.4', owner: 'identity', criticality: 'high'}),
    (s3:Node {id: 's3-bucket', name: 'S3 Bucket (reports)', type: 'storage', public_read: false, owner: 'data', criticality: 'medium'}),
    (vault:Node {id: 'vault-01', name: 'HashiCorp Vault', type: 'secrets', version: '1.16.0', owner: 'security', criticality: 'high'}),
    (prometheus:Node {id: 'prometheus', name: 'Prometheus', type: 'observability', owner: 'platform', criticality: 'low'}),
    (grafana:Node {id: 'grafana', name: 'Grafana', type: 'observability', version: '10.4.2', owner: 'platform', criticality: 'low'})

// Create Network Paths 
CREATE
    (internet)-[:CONNECTS_TO {port: 443, protocol: 'HTTPS'}]->(lb),
    (lb)-[:CONNECTS_TO {port: 8000, protocol: 'HTTP'}]->(api_gw),
    (api_gw)-[:CONNECTS_TO {port: 8080}]->(auth),
    (api_gw)-[:CONNECTS_TO {port:8081}]->(user),
    (api_gw)-[:CONNECTS_TO {port:8082}]->(order),
    (api_gw)-[:CONNECTS_TO {port: 8083}]->(payment),
    (auth)-[:CONNECTS_TO {port:5432}]->(pg_main),
    (auth)-[:CONNECTS_TO {port: 6379}]->(redis_session),
    (user)-[:CONNECTS_TO {port:5432}]->(pg_main),
    (order)-[:CONNECTS_TO {port:5432}]->(pg_order),
    (order)-[:CONNECTS_TO {port:9092}]->(kafka),
    (payment)-[:CONNECTS_TO {port: 5432}]->(pg_main),
    (payment)-[:CONNECTS_TO {port:8200}]->(vault),
    (inventory)-[:CONNECTS_TO {port: 9092}]->(kafka),
    (inventory)-[:CONNECTS_TO {port:5432}]->(pg_main),
    (notification)-[:CONNECTS_TO {port: 9092}]->(kafka),
    (report)-[:CONNECTS_TO {port: 5432}]->(pg_main),
    (report)-[:CONNECTS_TO {port:443}]->(s3),
    (admin)-[:CONNECTS_TO {port: 5432}]->(pg_main),
    (admin)-[:CONNECTS_TO {port: 8200}]->(vault),
    (kafka)-[:CONNECTS_TO {port: 9092}]->(notification),// Kafka delivers events TO notification (consumer relationship)
    (prometheus)-[:CONNECTS_TO {port:9090}]->(grafana)

// Installed software. Products are the names NVD uses, so that the version
// check can compare them with the affected versions of a CVE
CREATE
    (user)-[:RUNS]->(:Component {name: 'Log4j', version: '2.14.1', products: ['apache:log4j']}),
    (payment)-[:RUNS]->(:Component {name: 'Spring Framework', version: '5.3.17', products: ['vmware:spring_framework']}),
    (payment)-[:RUNS]->(:Component {name: 'Log4j', version: '2.17.1', products: ['apache:log4j']}),
    (auth)-[:RUNS]->(:Component {name: 'OpenSSH', version: '9.6p1', products: ['openbsd:openssh']}),
    (api_gw)-[:RUNS]->(:Component {name: 'OpenSSH', version: '9.2p1', products: ['openbsd:openssh']}),
    (order)-[:RUNS]->(:Component {name: 'Go', version: '1.21.1', products: ['golang:go']}),
    (lb)-[:RUNS]->(:Component {name: 'nginx', version: '1.25.3', products: ['f5:nginx', 'f5:nginx_open_source']}),
    (inventory)-[:RUNS]->(:Component {name: 'ActiveMQ', version: '5.17.5', products: ['apache:activemq']}),
    (notification)-[:RUNS]->(:Component {name: 'Node.js', version: '18.15.0', products: ['nodejs:node.js']}),
    (report)-[:RUNS]->(:Component {name: 'runc', version: '1.1.11', products: ['linuxfoundation:runc']}),
    (admin)-[:RUNS]->(:Component {name: 'Django', version: '4.2.10', products: ['djangoproject:django']}),
    (kafka)-[:RUNS]->(:Component {name: 'Kafka', version: '3.7.0', products: ['apache:kafka', 'apache:kafka_connect']}),
    (pg_main)-[:RUNS]->(:Component {name: 'PostgreSQL', version: '16.2', products: ['postgresql:postgresql']}),
    (pg_order)-[:RUNS]->(:Component {name: 'PostgreSQL', version: '16.2', products: ['postgresql:postgresql']}),
    (redis_session)-[:RUNS]->(:Component {name: 'Redis', version: '7.2.4', products: ['redis:redis']}),
    (vault)-[:RUNS]->(:Component {name: 'Vault', version: '1.16.0', products: ['hashicorp:vault']}),
    (grafana)-[:RUNS]->(:Component {name: 'Grafana', version: '10.4.2', products: ['grafana:grafana']})
;
