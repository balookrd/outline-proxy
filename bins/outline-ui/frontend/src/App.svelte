<script lang="ts">
  import { onMount } from 'svelte';
  import Topbar from './components/layout/Topbar.svelte';
  import Sidebar from './components/layout/Sidebar.svelte';
  import Toasts from './components/layout/Toasts.svelte';
  import Landing from './features/landing/Landing.svelte';
  import Users from './features/ss/Users.svelte';
  import Cluster from './features/ss/Cluster.svelte';
  import ServerSettings from './features/ss/ServerSettings.svelte';
  import ServerTopology from './features/ss/ServerTopology.svelte';
  import Uplinks from './features/ws/Uplinks.svelte';
  import Routing from './features/ws/Routing.svelte';
  import UplinkGroups from './features/ws/UplinkGroups.svelte';
  import Topology from './features/ws/Topology.svelte';
  import WsSettings from './features/ws/WsSettings.svelte';
  import { route, section } from './lib/router.svelte';
  import { loadMeta } from './lib/meta.svelte';

  onMount(() => {
    void loadMeta();
  });

  const view = $derived(section(route.path));
  const isCluster = $derived(route.path.startsWith('/ss/cluster'));
  const isSettings = $derived(route.path.startsWith('/ss/settings'));
  const isServerTopology = $derived(route.path === '/ss/topology' || route.path === '/ss/topology/');
  const isUplinks = $derived(route.path.startsWith('/ws/uplinks'));
  const isRouting = $derived(route.path.startsWith('/ws/routing'));
  const isGroups = $derived(route.path.startsWith('/ws/groups'));
  const isWsSettings = $derived(route.path.startsWith('/ws/settings'));
</script>

<div class="app">
  <Topbar />
  <Sidebar />
  <main class="main">
    {#if view === 'landing'}
      <Landing />
    {:else if isCluster}
      <Cluster />
    {:else if isSettings}
      <ServerSettings />
    {:else if isServerTopology}
      <ServerTopology />
    {:else if view === 'ss'}
      <Users />
    {:else if isRouting}
      <Routing />
    {:else if isGroups}
      <UplinkGroups />
    {:else if isUplinks}
      <Uplinks />
    {:else if isWsSettings}
      <WsSettings />
    {:else}
      <Topology />
    {/if}
  </main>
</div>
<Toasts />
