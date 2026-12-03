import { screen, waitFor, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { coolifyDeployment, coolifyKind, coolifyLog, coolifyProjects, coolifyStatus, dokployDetail, dokployProjects, dokployStatus } from '@/api/platform'
import { agent } from '@/mocks/agent'
import * as D from '@/mocks/data'
import { containerOf } from '@/screens/Service'
import { heading, renderApp } from './helpers'
import { server } from './server'

describe('Apps', () => {
  it('lists projects and services with a status word', async () => {
    const { user } = await renderApp('/apps')
    await heading('Apps')
    expect(await screen.findByRole('button', { name: /karma App · Running/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /iris Compose · Failed/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /karma-db Database · Running/ })).toBeInTheDocument()
    expect(screen.getByText('1 failed')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /karma App/ }))
    await heading('karma')
  })

  it('has an empty state', async () => {
    server.use(http.get('*/dokploy/project.all', () => HttpResponse.json([])))
    await renderApp('/apps')
    expect(await screen.findByText('No projects yet.')).toBeInTheDocument()
  })

  it('shows the passthrough error (Dokploy not configured)', async () => {
    agent.fail('GET /dokploy/project.all', 503, 'Dokploy is not configured')
    await renderApp('/apps')
    expect(await screen.findByRole('alert')).toHaveTextContent('Dokploy is not configured')
  })

  it('explains when no platform is set and hides the dock entry', async () => {
    await renderApp('/apps', { platform: 'none' })
    expect(await screen.findByText('No app platform is set. Choose Dokploy or Coolify in Settings.')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Apps' })).not.toBeInTheDocument()
  })
})

describe('Service', () => {
  it('redeploys after a confirmation', async () => {
    const { user } = await renderApp('/apps/application/app-karma')
    await heading('karma')
    expect(await screen.findByText('Running')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Redeploy' }))
    const dialog = await screen.findByRole('alertdialog', { name: 'Redeploy karma?' })
    expect(agent.calls).not.toContain('POST /dokploy/application.redeploy')
    await user.click(within(dialog).getByRole('button', { name: 'Redeploy' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/application.redeploy'))
    expect(agent.bodies.get('POST /dokploy/application.redeploy')).toEqual({ applicationId: 'app-karma' })
    expect(await screen.findByText('Redeploy started')).toBeInTheDocument()
  })

  it('stop needs a confirmation and can be cancelled', async () => {
    const { user } = await renderApp('/apps/application/app-karma')
    await heading('karma')
    await user.click(await screen.findByRole('button', { name: 'Stop' }))
    const dialog = await screen.findByRole('alertdialog', { name: 'Stop karma?' })
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(agent.calls).not.toContain('POST /dokploy/application.stop')
    await user.click(screen.getByRole('button', { name: 'Stop' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Stop' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/application.stop'))
  })

  it('a stopped service offers Start', async () => {
    agent.appStatus = 'idle'
    const { user } = await renderApp('/apps/application/app-karma')
    await user.click(await screen.findByRole('button', { name: 'Start' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/application.start'))
  })

  it('restart restarts the containers of the service', async () => {
    const { user } = await renderApp('/apps/application/app-karma')
    await user.click(await screen.findByRole('button', { name: 'Restart' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/docker.restartContainer'))
    expect(agent.bodies.get('POST /dokploy/docker.restartContainer')).toEqual({ containerId: 'c1' })
  })

  it('shows a refused action with the platform message', async () => {
    agent.fail('POST /dokploy/application.redeploy', 502, 'Dokploy answered 502')
    const { user } = await renderApp('/apps/application/app-karma')
    await user.click(await screen.findByRole('button', { name: 'Redeploy' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Redeploy' }))
    expect(await screen.findByText('Dokploy answered 502')).toBeInTheDocument()
  })

  it('lists deploys and opens one', async () => {
    const { user } = await renderApp('/apps/application/app-karma')
    await heading('karma')
    const row = await screen.findByRole('button', { name: /Fix login/ })
    expect(screen.getByRole('button', { name: /Add search/ })).toHaveTextContent('Build failed')
    await user.click(row)
    await heading('Fix login')
    expect(await screen.findByText('Build done')).toBeInTheDocument()
  })

  it('follows the container logs', async () => {
    const { user } = await renderApp('/apps/application/app-karma')
    await heading('karma')
    await user.click(screen.getByRole('tab', { name: 'Logs' }))
    expect(await screen.findByText(/karma-web-1 listening on :3000/)).toBeInTheDocument()
    expect(agent.calls).toContain('GET /logs/container/karma-web-1?tail=200')
  })

  it('saves a note (owner)', async () => {
    const { user } = await renderApp('/apps/application/app-karma?tab=notes')
    expect(await screen.findByText('Restart after 3 a.m. backup')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Edit note' }))
    const box = screen.getByRole('textbox', { name: 'Note' })
    await user.clear(box)
    await user.type(box, 'Keep 2 replicas')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Keep 2 replicas')).toBeInTheDocument()
    expect(agent.bodies.get('POST /notes')).toEqual({ serviceId: 'app-karma', text: 'Keep 2 replicas' })
  })

  it('shows what a version of the variables changed, masked (owner)', async () => {
    const { user } = await renderApp('/apps/application/app-karma?tab=env')
    const row = await screen.findByRole('button', { name: /DATABASE_URL, SENTRY_DSN/ })
    // The first version has nothing to compare with.
    expect(screen.getByText('No key changed')).toBeInTheDocument()
    await user.click(row)
    expect(await screen.findByText('Added')).toBeInTheDocument()
    expect(screen.getByText('Changed')).toBeInTheDocument()
    expect(screen.getByText('http••••')).toBeInTheDocument()
    expect(screen.queryByText('NODE_ENV')).not.toBeInTheDocument()
    expect(agent.calls.some((c) => c.startsWith('GET /env/diff'))).toBe(true)
  })

  it('a member reads notes but cannot edit them, and has no Env tab', async () => {
    await renderApp('/apps/application/app-karma?tab=notes', { role: 'member' })
    expect(await screen.findByText('Restart after 3 a.m. backup')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit note' })).not.toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: 'Env' })).not.toBeInTheDocument()
  })

  it('runs a read-only query on a Postgres database (owner)', async () => {
    agent.failures.clear()
    server.use(http.get('*/containers', () => HttpResponse.json([{ ...D.containers()[1], name: 'karma-db.1.abc' }])))
    const { user } = await renderApp('/apps/postgres/pg-karma?tab=data')
    expect(await screen.findByText('16.4')).toBeInTheDocument()
    const sql = screen.getByRole('textbox', { name: 'SQL' })
    await user.clear(sql)
    await user.type(sql, 'SELECT id, email FROM users')
    await user.click(screen.getByRole('button', { name: 'Run' }))
    expect(await screen.findByText('a@example.com')).toBeInTheDocument()
    expect(screen.getByText('2 rows')).toBeInTheDocument()
    expect(agent.bodies.get('POST /db/karma-db.1.abc/query')).toEqual({ sql: 'SELECT id, email FROM users', database: null })
  })

  it('shows the agent refusal of a write query', async () => {
    server.use(http.get('*/containers', () => HttpResponse.json([{ ...D.containers()[1], name: 'karma-db' }])))
    const { user } = await renderApp('/apps/postgres/pg-karma?tab=data')
    const sql = await screen.findByRole('textbox', { name: 'SQL' })
    await user.clear(sql)
    await user.type(sql, 'DELETE FROM users')
    await user.click(screen.getByRole('button', { name: 'Run' }))
    expect((await screen.findAllByText('Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES')).length).toBeGreaterThan(0)
  })

  it('an unknown kind is refused', async () => {
    await renderApp('/apps/printer/x')
    expect(await screen.findByText('This service is not known here.')).toBeInTheDocument()
  })
})

describe('Deploy', () => {
  it('finds the log path from a deep link with only the id, and offers a redeploy after a failure', async () => {
    const { user } = await renderApp('/deploy/dep-1')
    await heading('Add search')
    expect(await screen.findByText('Failed')).toBeInTheDocument()
    expect(await screen.findByText('Cloning karma@main')).toBeInTheDocument()
    expect(agent.calls.some((c) => c.startsWith('GET /logs/deployment?path=%2Fetc%2Fdokploy%2Flogs%2Fkarma%2Fdep-1.log'))).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Redeploy' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/application.redeploy'))
  })

  it('cancels a running deploy after a confirmation', async () => {
    server.use(http.get('*/dokploy/deployment.all', () => HttpResponse.json([{ ...D.dokployDeployments()[0], status: 'running' }])))
    const { user } = await renderApp('/deploy/dep-2?kind=application&id=app-karma')
    await user.click(await screen.findByRole('button', { name: 'Cancel the deploy' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Cancel the deploy' }))
    await waitFor(() => expect(agent.calls).toContain('POST /dokploy/application.cancelDeployment'))
  })

  it('says when a deploy has no log', async () => {
    server.use(http.get('*/dokploy/deployment.allCentralized', () => HttpResponse.json([])))
    await renderApp('/deploy/nope')
    expect(await screen.findByText('This deploy has no log on the server.')).toBeInTheDocument()
  })
})

describe('platform mapping', () => {
  it('maps Dokploy projects with environments and the older flat shape', () => {
    const p = dokployProjects(D.dokployProjects())
    expect(p[0]?.envs[0]?.services.map((s) => `${s.kind}:${s.id}:${s.status}`)).toEqual(['application:app-karma:done', 'compose:cmp-iris:error', 'postgres:pg-karma:done'])
    const flat = dokployProjects([{ projectId: 'p', name: 'Old', applications: [{ applicationId: 'a', name: 'a', applicationStatus: 'running' }] }])
    expect(flat[0]?.envs[0]).toMatchObject({ name: null, services: [{ id: 'a', status: 'running' }] })
    expect(dokployProjects('nope')).toEqual([])
    expect(dokployStatus('weird')).toBe('idle')
    expect(dokployDetail({ replicas: '2', name: 'x' }).replicas).toBe(2)
  })

  it('maps Coolify statuses, kinds, logs and deployments', () => {
    expect(coolifyStatus('running:healthy')).toBe('done')
    expect(coolifyStatus('running:unhealthy')).toBe('error')
    expect(coolifyStatus('restarting')).toBe('running')
    expect(coolifyStatus('exited')).toBe('idle')
    expect(coolifyKind('standalone-mongodb')).toBe('mongo')
    expect(coolifyKind('service')).toBe('compose')
    expect(coolifyKind('dragonfly')).toBe('redis')
    expect(coolifyLog(JSON.stringify([{ output: 'a\nb' }, { output: 'secret', hidden: true }]))).toEqual(['a', 'b'])
    expect(coolifyLog('plain\nlines')).toEqual(['plain', 'lines'])
    expect(coolifyLog('')).toBeNull()
    expect(coolifyDeployment({ deployment_uuid: 'd', status: 'in_progress' }, 'app')).toMatchObject({ status: 'running', finishedAt: null })
    const projects = coolifyProjects([{ uuid: 'p1', name: 'P' }], { p1: [{ id: 7, name: 'production' }] }, [{ uuid: 'r1', name: 'web', type: 'application', environment_id: 7, status: 'running:healthy' }])
    expect(projects[0]?.envs[0]?.services[0]).toMatchObject({ id: 'r1', kind: 'application', status: 'done' })
  })

  it('finds the container of a service', () => {
    expect(containerOf(['karma-web-1', 'other'], 'karma-web')).toBe('karma-web-1')
    expect(containerOf(['/karma-web'], 'karma-web')).toBe('/karma-web')
    expect(containerOf(['x'], 'karma')).toBeNull()
    expect(containerOf(['x'], null)).toBeNull()
  })
})

describe('Coolify platform', () => {
  it('lists Coolify resources through the passthrough', async () => {
    server.use(
      http.get('*/coolify/projects', () => HttpResponse.json([{ uuid: 'p1', name: 'Shop' }])),
      http.get('*/coolify/resources', () => HttpResponse.json([{ uuid: 'r1', name: 'web', type: 'application', environment_id: 1, status: 'running:healthy' }])),
      http.get('*/coolify/projects/p1/environments', () => HttpResponse.json([{ id: 1, name: 'production' }])),
    )
    await renderApp('/apps', { platform: 'coolify' })
    expect(await screen.findByRole('button', { name: /web App · Running/ })).toBeInTheDocument()
  })
})
