#!/usr/bin/env python3
"""
GraphQL Scanner Module for APIScan
Specialized scanning for GraphQL APIs

Author: Brandon Hart
"""

import requests
import json
from typing import Dict, List, Any, Optional

class GraphQLScanner:
    """Scanner specialized for GraphQL APIs"""

    def __init__(self, target: str, session: requests.Session):
        self.target = target
        self.session = session
        self.schema = None
        self.queries = []
        self.mutations = []
        self.vulnerabilities = []

    def scan(self) -> Dict[str, Any]:
        """Run complete GraphQL scan"""
        results = {
            'graphql_detected': False,
            'introspection_enabled': False,
            'queries': [],
            'mutations': [],
            'vulnerabilities': []
        }

        # Check if GraphQL endpoint exists
        if not self.detect_graphql():
            return results

        results['graphql_detected'] = True

        # Try introspection query
        if self.check_introspection():
            results['introspection_enabled'] = True
            schema = self.get_schema()
            if schema:
                results['queries'] = self.queries
                results['mutations'] = self.mutations

        # Run security tests
        results['vulnerabilities'] = self.security_tests()

        return results

    def detect_graphql(self) -> bool:
        """Detect if endpoint is GraphQL"""
        graphql_paths = [
            '/graphql',
            '/graphiql',
            '/api/graphql',
            '/v1/graphql',
            '/query',
            '/gql'
        ]

        for path in graphql_paths:
            url = self.target.rstrip('/') + path
            try:
                # Try a simple GraphQL query
                query = {'query': '{__typename}'}
                resp = self.session.post(url, json=query, timeout=10)

                if resp.status_code == 200 and 'data' in resp.text:
                    self.target = url
                    return True
            except:
                continue

        return False

    def check_introspection(self) -> bool:
        """Check if introspection is enabled"""
        introspection_query = {
            'query': '''
                {
                    __schema {
                        queryType { name }
                    }
                }
            '''
        }

        try:
            resp = self.session.post(self.target, json=introspection_query, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                return 'data' in data and '__schema' in data['data']
        except:
            pass

        return False

    def get_schema(self) -> Optional[Dict]:
        """Retrieve full GraphQL schema via introspection"""
        full_introspection = {
            'query': '''
                query IntrospectionQuery {
                    __schema {
                        queryType { name }
                        mutationType { name }
                        subscriptionType { name }
                        types {
                            ...FullType
                        }
                        directives {
                            name
                            description
                            locations
                            args {
                                ...InputValue
                            }
                        }
                    }
                }

                fragment FullType on __Type {
                    kind
                    name
                    description
                    fields(includeDeprecated: true) {
                        name
                        description
                        args {
                            ...InputValue
                        }
                        type {
                            ...TypeRef
                        }
                    }
                }

                fragment InputValue on __InputValue {
                    name
                    description
                    type { ...TypeRef }
                    defaultValue
                }

                fragment TypeRef on __Type {
                    kind
                    name
                    ofType {
                        kind
                        name
                        ofType {
                            kind
                            name
                        }
                    }
                }
            '''
        }

        try:
            resp = self.session.post(self.target, json=full_introspection, timeout=30)
            if resp.status_code == 200:
                schema = resp.json()
                self.parse_schema(schema)
                return schema
        except:
            pass

        return None

    def parse_schema(self, schema: Dict):
        """Parse GraphQL schema to extract queries and mutations"""
        try:
            types = schema['data']['__schema']['types']

            # Find Query type
            query_type = schema['data']['__schema']['queryType']['name']
            for type_def in types:
                if type_def['name'] == query_type and type_def['fields']:
                    self.queries = [field['name'] for field in type_def['fields']]

            # Find Mutation type
            mutation_type_name = schema['data']['__schema'].get('mutationType')
            if mutation_type_name:
                mutation_type = mutation_type_name['name']
                for type_def in types:
                    if type_def['name'] == mutation_type and type_def['fields']:
                        self.mutations = [field['name'] for field in type_def['fields']]
        except:
            pass

    def security_tests(self) -> List[Dict[str, Any]]:
        """Run GraphQL-specific security tests"""
        vulnerabilities = []

        # Test for introspection (information disclosure)
        if self.check_introspection():
            vulnerabilities.append({
                'severity': 'MEDIUM',
                'type': 'Introspection Enabled',
                'description': 'GraphQL introspection is enabled, exposing full schema',
                'recommendation': 'Disable introspection in production'
            })

        # Test for query depth limit
        if self.test_query_depth():
            vulnerabilities.append({
                'severity': 'HIGH',
                'type': 'No Query Depth Limit',
                'description': 'Deep nested queries accepted - potential DoS',
                'recommendation': 'Implement query depth limiting'
            })

        # Test for query complexity limit
        if self.test_query_complexity():
            vulnerabilities.append({
                'severity': 'HIGH',
                'type': 'No Query Complexity Limit',
                'description': 'Complex queries accepted - potential DoS',
                'recommendation': 'Implement query complexity analysis'
            })

        # Test for batch query limit
        if self.test_batch_queries():
            vulnerabilities.append({
                'severity': 'MEDIUM',
                'type': 'No Batch Query Limit',
                'description': 'Unlimited batch queries allowed',
                'recommendation': 'Limit number of queries per request'
            })

        # Test for field suggestions (info disclosure)
        if self.test_field_suggestions():
            vulnerabilities.append({
                'severity': 'LOW',
                'type': 'Field Suggestions Enabled',
                'description': 'Field suggestions leak schema information',
                'recommendation': 'Disable field suggestions in production'
            })

        # Test for SQL injection in resolvers
        injection_vulns = self.test_injection()
        vulnerabilities.extend(injection_vulns)

        return vulnerabilities

    def test_query_depth(self) -> bool:
        """Test if deeply nested queries are allowed"""
        # Create a deeply nested query (depth 15)
        nested_query = {
            'query': '''
                {
                    user {
                        posts {
                            comments {
                                author {
                                    posts {
                                        comments {
                                            author {
                                                posts {
                                                    comments {
                                                        author {
                                                            posts {
                                                                comments {
                                                                    author { id }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            '''
        }

        try:
            resp = self.session.post(self.target, json=nested_query, timeout=10)
            # If query executes (even with errors), depth limiting might not be in place
            return resp.status_code == 200
        except:
            return False

    def test_query_complexity(self) -> bool:
        """Test if complex queries are allowed"""
        # Create a query requesting many fields
        complex_query = {
            'query': '''
                {
                    users { id name email phone address }
                    posts { id title content author { id name email } }
                    comments { id text author { id name email } post { id title } }
                }
            '''
        }

        try:
            resp = self.session.post(self.target, json=complex_query, timeout=10)
            return resp.status_code == 200
        except:
            return False

    def test_batch_queries(self) -> bool:
        """Test if batch queries have limits"""
        # Send 50 queries in one request
        batch = []
        for i in range(50):
            batch.append({
                'query': f'query Q{i} {{ __typename }}'
            })

        try:
            resp = self.session.post(self.target, json=batch, timeout=10)
            return resp.status_code == 200
        except:
            return False

    def test_field_suggestions(self) -> bool:
        """Test if field suggestions are enabled"""
        query = {
            'query': '{ nonExistentField }'
        }

        try:
            resp = self.session.post(self.target, json=query, timeout=10)
            # Check if response contains "did you mean" suggestions
            return 'did you mean' in resp.text.lower() or 'suggestion' in resp.text.lower()
        except:
            return False

    def test_injection(self) -> List[Dict[str, Any]]:
        """Test for injection vulnerabilities in resolvers"""
        vulnerabilities = []

        # SQL injection payloads
        sql_payloads = [
            "1' OR '1'='1",
            "1'; DROP TABLE users--",
            "' UNION SELECT NULL--"
        ]

        # NoSQL injection payloads
        nosql_payloads = [
            '{"$gt": ""}',
            '{"$ne": null}'
        ]

        # Test with common query parameters
        test_queries = [
            'query Test($id: String!) { user(id: $id) { id } }',
            'query Test($search: String!) { search(query: $search) { results } }'
        ]

        for query_template in test_queries:
            for payload in sql_payloads + nosql_payloads:
                query = {
                    'query': query_template,
                    'variables': {'id': payload, 'search': payload}
                }

                try:
                    resp = self.session.post(self.target, json=query, timeout=10)

                    # Check for error messages indicating injection
                    error_indicators = [
                        'sql', 'mysql', 'postgresql', 'sqlite',
                        'syntax error', 'query failed', 'database error'
                    ]

                    if any(indicator in resp.text.lower() for indicator in error_indicators):
                        vulnerabilities.append({
                            'severity': 'CRITICAL',
                            'type': 'Potential Injection Vulnerability',
                            'description': f'Injection payload triggered error: {payload[:30]}...',
                            'recommendation': 'Implement proper input validation and parameterized queries'
                        })
                        break
                except:
                    pass

        return vulnerabilities

def main():
    """Test the GraphQL scanner"""
    import sys

    if len(sys.argv) < 2:
        print("Usage: python graphql_scanner.py <target_url>")
        sys.exit(1)

    target = sys.argv[1]
    session = requests.Session()

    scanner = GraphQLScanner(target, session)
    results = scanner.scan()

    print(json.dumps(results, indent=2))

if __name__ == '__main__':
    main()
