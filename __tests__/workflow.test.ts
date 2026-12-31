import {expect, test} from '@jest/globals'
import fs from 'fs'
import yaml from 'js-yaml'
import path from 'path'

test('publishing workflow releases with SBOMs and attestations', () => {
  const workflowPath = path.resolve('.github/workflows/publishing.yml')
  expect(fs.existsSync(workflowPath)).toBe(true)

  const workflowContent = fs.readFileSync(workflowPath, 'utf8')
  const workflow = yaml.load(workflowContent) as any

  expect(workflow).toBeDefined()
  expect(workflow.jobs).toBeDefined()

  // The release (with SBOMs and artifact attestations) is created by the shared
  // reusable workflow in devops-actions/.github, pinned to a commit SHA
  const releaseJob = workflow.jobs.release
  expect(releaseJob).toBeDefined()
  expect(releaseJob.uses).toMatch(
    /^devops-actions\/\.github\/\.github\/workflows\/rw-release-attestation\.yml@[0-9a-f]{40}$/
  )

  // The reusable workflow needs these permissions to create, sign and store the attestations
  expect(releaseJob.permissions).toEqual({
    contents: 'write',
    'id-token': 'write',
    attestations: 'write'
  })

  // Only release after the build and the action tests passed
  expect(workflow.jobs.build).toBeDefined()
  expect(releaseJob.needs).toBe('build')
})

test('check-for-release workflow calls the shared release check', () => {
  const workflowPath = path.resolve('.github/workflows/check-for-release.yml')
  expect(fs.existsSync(workflowPath)).toBe(true)

  const workflowContent = fs.readFileSync(workflowPath, 'utf8')
  const workflow = yaml.load(workflowContent) as any

  expect(workflow).toBeDefined()
  expect(workflow.jobs).toBeDefined()

  // The shared reusable workflow in devops-actions/.github creates the labels and the
  // release issue, pinned to a commit SHA
  const checkJob = workflow.jobs['check-release']
  expect(checkJob).toBeDefined()
  expect(checkJob.uses).toMatch(
    /^devops-actions\/\.github\/\.github\/workflows\/time-for-new-release\.yml@[0-9a-f]{40}$/
  )

  // The reusable workflow needs these permissions to read the history and manage the issue
  expect(workflow.permissions).toEqual({
    contents: 'read',
    issues: 'write'
  })
})
