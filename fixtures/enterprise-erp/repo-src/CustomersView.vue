<template>
  <section class="customers-view">
    <h2>Customers</h2>
  </section>
</template>

<script setup lang="ts">
const GRAPHQL_URL = '/graphql';

/**
 * Fetch enterprise customer ARR overview filtered by tier.
 */
export async function fetchCustomers(tier?: 'enterprise' | 'growth') {
  return fetch(GRAPHQL_URL, {
    method: 'POST',
    body: JSON.stringify({
      operationName: 'GetCustomerOverview',
      query: 'query GetCustomerOverview($tier: String) { customers(tier: $tier) { id name tier arr } }',
      variables: { tier }
    })
  });
}

/**
 * Update a customer's commercial tier (mutating GraphQL mutation).
 */
export async function updateCustomerTier(id: string, tier: 'enterprise' | 'growth') {
  return fetch(GRAPHQL_URL, {
    method: 'POST',
    body: JSON.stringify({
      operationName: 'UpdateCustomerTier',
      query: 'mutation UpdateCustomerTier($id: ID!, $tier: String!) { updateCustomerTier(id: $id, tier: $tier) { id tier } }',
      variables: { id, tier }
    })
  });
}
</script>
